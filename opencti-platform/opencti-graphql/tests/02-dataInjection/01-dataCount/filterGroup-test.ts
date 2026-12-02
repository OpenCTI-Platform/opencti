import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, testContext, TESTING_USERS } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { addAllowedMarkingDefinition } from '../../../src/domain/markingDefinition';
import { deleteElementById, distributionRelations } from '../../../src/database/middleware';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../../../src/schema/stixMetaObject';
import { RELATION_OBJECT_MARKING } from '../../../src/schema/stixRefRelationship';
import {
  ABSTRACT_INTERNAL_OBJECT,
  ABSTRACT_STIX_CORE_OBJECT,
  ABSTRACT_STIX_CORE_RELATIONSHIP,
  ENTITY_TYPE_CONTAINER,
  ENTITY_TYPE_LOCATION,
  ID_INTERNAL,
} from '../../../src/schema/general';
import { ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import {
  BULK_SEARCH_KEYWORDS_FILTER,
  COMPUTED_RELIABILITY_FILTER,
  IDS_FILTER,
  INSTANCE_RELATION_FILTER,
  INSTANCE_RELATION_TYPES_FILTER,
  RELATION_FROM_FILTER,
  RELATION_FROM_TYPES_FILTER,
  RELATION_TO_FILTER,
  RELATION_TO_TYPES_FILTER,
  SOURCE_RELIABILITY_FILTER,
} from '../../../src/utils/filtering/filtering-constants';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { addUser, findById } from '../../../src/modules/user/user-domain';
import { ENTITY_TYPE_USER } from '../../../src/schema/internalObject';
import { getFakeAuthUser } from '../../utils/domainQueryHelper';
import { SETTINGS_SET_ACCESSES } from '../../../src/utils/access';
import { ENTITY_TYPE_MALWARE_ANALYSIS } from '../../../src/modules/malwareAnalysis/malwareAnalysis-types';
import { monthsAgo, utcDate, yearsAgo } from '../../../src/utils/format';

// File to test dynamic filtering with different keys, operators, modes, combinations

// Shape of the edges read in the lists returned by the queries below
type NamedNodeEdge = { node: { name: string } };

// Converting monthsAgo and yearsAgo to iso string to be used in tests
const isoMonthsAgo = (months: number) => utcDate(monthsAgo(months)).toISOString();
const isoYearsAgo = (years: number) => utcDate(yearsAgo(years)).toISOString();

// test queries involving dynamic filters

const REPORT_LIST_QUERY = gql`
    query reports(
        $filters: FilterGroup
    ) {
        reports(
            filters: $filters
        ) {
            edges {
                node {
                    id
                    name
                    description
                    published
                    report_types
                    confidence
                    objectMarking {
                      id
                      standard_id
                      definition
                    }
                }
            }
        }
    }
`;

const LIST_QUERY = gql`
    query globalSearch(
        $filters: FilterGroup
    ) {
        globalSearch(
            filters: $filters
        ) {
            edges {
                node {
                    id
                    standard_id
                    representative {
                        main
                    }
                    entity_type
                }
            }
        }
    }
`;

const LIST_WITH_RELATIONSHIPS_QUERY = gql`
    query globalSearchWithRelationships(
        $types: [String]
        $filters: FilterGroup
        $search: String
    ) {
        globalSearchWithRelationships(
            types: $types
            filters: $filters
            search: $search
        ) {
            edges {
                node {
                    ... on BasicObject {
                        id
                        standard_id
                        entity_type
                    }
                    ... on BasicRelationship {
                        id
                        standard_id
                        entity_type
                    }
                    ... on StixCoreRelationship {
                        relationship_type
                        from {
                            ... on BasicObject {
                                id
                                standard_id
                            }
                            ... on StixObject {
                                representative {
                                    main
                                }
                            }
                        }
                        to {
                            ... on BasicObject {
                                id
                            }
                        }
                    }
                }
            }
        }
    }
`;

const RELATIONSHIP_QUERY = gql`
    query stixCoreRelationships(
        $filters: FilterGroup
    ) {
        stixCoreRelationships(filters: $filters) {
            edges {
                node {
                    id
                    relationship_type
                    start_time
                    stop_time
                }
            }
        }
    }
`;

const READ_REPORT_QUERY = gql`
    query report($id: String!) {
        report(id: $id) {
            id
            standard_id
            name
        }
    }
`;

const READ_MARKING_QUERY = gql`
    query markingDefinition($id: String!) {
        markingDefinition(id: $id) {
            id
            standard_id
        }
    }
`;

describe('Complex filters combinations for elastic queries', () => {
  let report1InternalId: string;
  let report2InternalId: string;
  let report3InternalId: string;
  let report4InternalId: string;
  let report5InternalId: string;
  const report1StixId = 'report--994491f0-f114-4e41-bcf0-3288c0324f01';
  const report2StixId = 'report--994491f0-f114-4e41-bcf0-3288c0324f02';
  const report3StixId = 'report--994491f0-f114-4e41-bcf0-3288c0324f03';
  const report4StixId = 'report--994491f0-f114-4e41-bcf0-3288c0324f04';
  const report5StixId = 'report--994491f0-f114-4e41-bcf0-3288c0324f05';
  let marking1StixId: string;
  let marking1Id: string;
  let marking2StixId: string;
  let marking2Id: string;
  let marking3StixId: string;
  let marking3Id: string;
  let locationInternalId: string;
  let intrusionSetInternalId: string;
  it('should testing environment created', async () => {
    const CREATE_QUERY = gql`
        mutation ReportAdd($input: ReportAddInput!) {
            reportAdd(input: $input) {
                id
                standard_id
                name
            }
        }
    `;
    // Create a marking
    const marking1Input = {
      definition_type: 'TLP',
      definition: 'TLP:NEW',
      x_opencti_order: 1,
    };
    const marking2Input = {
      definition_type: 'TEST',
      definition: 'TEST:2',
      x_opencti_order: 2,
    };
    const marking3Input = {
      definition_type: 'PAP',
      definition: 'PAP:NEW',
      x_opencti_order: 3,
    };
    const marking1 = await addAllowedMarkingDefinition(testContext, ADMIN_USER, marking1Input);
    marking1StixId = marking1.standard_id;
    marking1Id = marking1.id;
    const marking2 = await addAllowedMarkingDefinition(testContext, ADMIN_USER, marking2Input);
    marking2StixId = marking2.standard_id;
    marking2Id = marking2.id;
    const marking3 = await addAllowedMarkingDefinition(testContext, ADMIN_USER, marking3Input);
    marking3StixId = marking3.standard_id;
    marking3Id = marking3.id;
    // Create the reports
    const REPORT1 = {
      input: {
        name: 'Report1',
        stix_id: report1StixId,
        description: 'Report1 description',
        published: isoMonthsAgo(6),
        objectMarking: [marking1StixId, marking2StixId],
        report_types: ['threat-report'],
        confidence: 10,
      },
    };
    const REPORT2 = {
      input: {
        name: 'Report2',
        stix_id: report2StixId,
        description: 'Report2 description',
        lang: 'Report1',
        published: isoMonthsAgo(12),
        objectMarking: [marking2StixId],
        report_types: ['threat-report', 'internal-report'],
        confidence: 20,
      },
    };
    const REPORT3 = {
      input: {
        name: 'Report3',
        stix_id: report3StixId,
        published: isoYearsAgo(10),
        report_types: ['internal-report'],
        confidence: 30,
      },
    };
    const REPORT4 = {
      input: {
        name: 'Report4',
        description: '', // empty string
        stix_id: report4StixId,
        published: isoMonthsAgo(12),
        objectMarking: [marking2StixId, marking1StixId, marking3StixId],
        confidence: 40,
      },
    };
    const REPORT5 = {
      input: {
        name: 'Report5',
        description: null,
        stix_id: report5StixId,
        published: isoMonthsAgo(1),
        report_types: ['threat-report', 'internal-report'],
        objectMarking: [],
        confidence: 11,
      },
    };
    const report1 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: REPORT1,
    });
    const report2 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: REPORT2,
    });
    const report3 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: REPORT3,
    });
    const report4 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: REPORT4,
    });
    const report5 = await queryAsAdmin({
      query: CREATE_QUERY,
      variables: REPORT5,
    });
    expect(report1).not.toBeNull();
    expect(report1.data?.reportAdd).not.toBeNull();
    expect(report1.data?.reportAdd.name).toEqual('Report1');
    expect(report2).not.toBeNull();
    expect(report2.data?.reportAdd).not.toBeNull();
    expect(report2.data?.reportAdd.name).toEqual('Report2');
    expect(report3).not.toBeNull();
    expect(report3.data?.reportAdd).not.toBeNull();
    expect(report3.data?.reportAdd.name).toEqual('Report3');
    expect(report4).not.toBeNull();
    expect(report4.data?.reportAdd).not.toBeNull();
    expect(report4.data?.reportAdd.name).toEqual('Report4');
    expect(report5).not.toBeNull();
    expect(report5.data?.reportAdd).not.toBeNull();
    expect(report5.data?.reportAdd.name).toEqual('Report5');
    report1InternalId = report1.data?.reportAdd.id;
    report2InternalId = report2.data?.reportAdd.id;
    report3InternalId = report3.data?.reportAdd.id;
    report4InternalId = report4.data?.reportAdd.id;
    report5InternalId = report5.data?.reportAdd.id;
    // Fetch a location and an intrusion set internal ids
    const location = await storeLoadById(testContext, ADMIN_USER, 'location--c3794ffd-0e71-4670-aa4d-978b4cbdc72c', ENTITY_TYPE_LOCATION);
    locationInternalId = location.internal_id;
    const intrusionSet = await storeLoadById(testContext, ADMIN_USER, 'intrusion-set--18854f55-ac7c-4634-bd9a-352dd07613b7', ENTITY_TYPE_INTRUSION_SET);
    intrusionSetInternalId = intrusionSet.internal_id;
  });
  it('should list entities according to filters: filters with unexisting values', async () => {
    const queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'report_types',
            operator: 'eq',
            values: ['unexistingType'],
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(0);
  });
  it('should list entities according to filters: no filters', async () => {
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(6); // the 5 reports created + the report in DATA-TEST-STIX2_v2.json
    queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY });
    expect(queryResult.data?.reports.edges.length).toEqual(6);
  });
  it('should list entities according to filters: one filter', async () => {
    // report_types = threat-report
    const queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'report_types',
              operator: 'eq',
              values: ['threat-report'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(4); // 3 of the created reports + the report in DATA-TEST-STIX2_v2.json
  });
  it('should list entities according to filters: filters with different operators', async () => {
    // (report_types = threat-report) AND (report_types != internal-report)
    const queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'report_types',
              operator: 'eq',
              values: ['threat-report'],
              mode: 'or',
            },
            {
              key: 'report_types',
              operator: 'not_eq',
              values: ['internal-report'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2); // report1 and the report in DATA-TEST-STIX2_v2.json
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
  });
  it('should list entities according to filters: filters with different modes for the main filter group', async () => {
    // (published after 9 months ago) OR (published before 5 years ago)
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'published',
              operator: 'gt',
              values: [isoMonthsAgo(9)],
              mode: 'or',
            },
            {
              key: 'published',
              operator: 'lt',
              values: [isoYearsAgo(5)],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(4); // report1, report3, report5 and report in DATA-TEST-STIX2_v2.json
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
    // (published after 9 months ago) AND (published before 5 years ago)
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'published',
              operator: 'gt',
              values: [isoMonthsAgo(9)],
              mode: 'or',
            },
            {
              key: 'published',
              operator: 'lt',
              values: [isoYearsAgo(5)],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(0);
  });
  it('should list entities according to filters: filters with different modes between the values of a filter', async () => {
    // (report_types = internal-report OR threat-report)
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'report_types',
              operator: 'eq',
              values: ['internal-report', 'threat-report'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(5); // 4 of the reports created + the report in DATA-TEST-STIX2_v2.json
    // (report_types = internal-report AND threat-report)
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'report_types',
              operator: 'eq',
              values: ['internal-report', 'threat-report'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report5')).toBeTruthy();
  });
  it('should list entities according to filters: filters and filter groups', async () => {
    // (report_types = threat-report AND published before 9 months ago)
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'report_types',
              operator: 'eq',
              values: ['threat-report'],
              mode: 'or',
            },
            {
              key: 'published',
              operator: 'lt',
              values: [isoMonthsAgo(9)],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
    //  (published before 9 months ago) AND (report_types = threat-report OR objects malwareXX)
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'published',
              operator: 'lt',
              values: [isoMonthsAgo(9)],
              mode: 'or',
            },
          ],
          filterGroups: [
            {
              mode: 'or',
              filters: [
                {
                  key: 'report_types',
                  operator: 'eq',
                  values: ['threat-report'],
                  mode: 'or',
                },
                {
                  key: 'objects',
                  operator: 'eq',
                  values: ['malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714'],
                  mode: 'or',
                },
              ],
              filterGroups: [],
            },
          ],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
    // (marking = marking1 AND marking2) OR (report_types = threat-report AND published before 9 months ago)
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'objectMarking',
              operator: 'eq',
              values: [marking1Id, marking2Id],
              mode: 'and',
            },
          ],
          filterGroups: [
            {
              mode: 'and',
              filters: [
                {
                  key: 'report_types',
                  operator: 'eq',
                  values: ['threat-report'],
                  mode: 'or',
                },
                {
                  key: 'published',
                  operator: 'lt',
                  values: [isoMonthsAgo(9)],
                  mode: 'or',
                },
              ],
              filterGroups: [],
            },
          ],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(4);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report4')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
  });
  it('should list entities according to filters: complex filter combination with groups and filters imbrication', async () => {
    const queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'confidence',
              operator: 'gt',
              values: ['50'],
              mode: 'or',
            },
          ],
          filterGroups: [
            {
              mode: 'and',
              filters: [
                {
                  key: 'confidence',
                  operator: 'gt',
                  values: ['15'],
                  mode: 'or',
                },
              ],
              filterGroups: [
                {
                  mode: 'or',
                  filters: [
                    {
                      key: 'report_types',
                      operator: 'not_eq',
                      values: ['internal-report'],
                      mode: 'or',
                    },
                  ],
                  filterGroups: [{
                    mode: 'and',
                    filters: [
                      {
                        key: 'report_types',
                        operator: 'eq',
                        values: ['internal-report', 'threat-report'],
                        mode: 'or',
                      },
                      {
                        key: 'objectMarking',
                        operator: 'eq',
                        values: [marking2Id],
                        mode: 'and',
                      },
                    ],
                    filterGroups: [],
                  }],
                },
              ],
            },
          ],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report4')).toBeTruthy();
  });
  it('should list entities according to filters: complex filters combination with several groups at the same level', async () => {
    // [(confidence > 25) AND (marking = marking2)]
    // OR
    // [(confidence <= 10) AND (report_types = threat-report OR marking = marking1))]
    const queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [],
          filterGroups: [
            {
              mode: 'and',
              filters: [
                {
                  key: 'confidence',
                  operator: 'gt',
                  values: ['25'],
                  mode: 'or',
                },
                {
                  key: 'objectMarking',
                  operator: 'eq',
                  values: [marking2Id],
                  mode: 'or',
                },
              ],
              filterGroups: [],
            },
            {
              mode: 'and',
              filters: [
                {
                  key: 'confidence',
                  operator: 'lte',
                  values: ['10'],
                  mode: 'or',
                },
              ],
              filterGroups: [{
                mode: 'or',
                filters: [
                  {
                    key: 'report_types',
                    operator: 'eq',
                    values: ['threat-report'],
                    mode: 'or',
                  },
                  {
                    key: 'objectMarking',
                    operator: 'eq',
                    values: [marking1Id],
                    mode: 'or',
                  },
                ],
                filterGroups: [],
              }],
            },
          ],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(3);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report4')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
  });
  it('should list entities according to filters: filter with \'nil\' and \'not_nil\' operators on arrays', async () => {
    // test for 'nil': objectMarking is empty
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'objectMarking',
              operator: 'nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report5')).toBeTruthy();
    // test for 'not_nil': objectMarking is not empty
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'objectMarking',
              operator: 'not_nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(4);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeFalsy();
  });
  it('should list entities according to filters: \'nil\' / \'not_nil\' operators on strings', async () => {
    // description is empty
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'description',
              operator: 'nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(3);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeTruthy(); // description is undefined
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report4')).toBeTruthy(); // description is empty string
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report5')).toBeTruthy(); // description is null
    // description is not empty
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'description',
              operator: 'not_nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(3); // 'Report1', 'Report2', 'A demo for testing purpose'
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
  });
  it('should list entities according to filters: \'nil\' / \'not_nil\' operators on dates', async () => {
    // start_time is empty
    let queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'start_time',
              operator: 'nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    // 4 relationships with no start_time + 4 relationships with start_time <= '1970-01-01T01:00:00.000Z'
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(8);
    // stop_time is empty
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'stop_time',
              operator: 'nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    // 4 relationships with no stop_time + 3 with stop_time <= '1970-01-01T01:00:00.000Z' + 1 with stop_time = '5138-11-16T09:46:40.000Z'
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(8);
    // stop_time is not empty
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'stop_time',
              operator: 'not_nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    // 24 relationships - 8 with empty stop_time
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(16);
  });
  it('should list entities according to filters: \'nil\' / \'not_nil\' operators on numbers', async () => {
    const VULNERABILITY_CREATE_QUERY = gql`
      mutation VulnerabilityAdd($input: VulnerabilityAddInput!) {
        vulnerabilityAdd(input: $input) {
          id
        }
      }
    `;
    const VULNERABILITY_DELETE_QUERY = gql`
      mutation vulnerabilityDelete($id: ID!) {
        vulnerabilityEdit(id: $id) {
          delete
        }
      }
    `;
    const VULNERABILITY_LIST_QUERY = gql`
      query vulnerabilities($filters: FilterGroup) {
        vulnerabilities(filters: $filters) {
          edges {
            node {
              id
              name
            }
          }
        }
      }
    `;
    // a score of 0 is a value: it must not be considered as empty
    const vulnerabilitiesToCreate = [
      { name: 'NumericNilVulnerabilityWithScore', x_opencti_cvss_base_score: 7.5 },
      { name: 'NumericNilVulnerabilityWithZeroScore', x_opencti_cvss_base_score: 0 },
      { name: 'NumericNilVulnerabilityWithoutScore' },
    ];
    const vulnerabilityNames = vulnerabilitiesToCreate.map((v) => v.name);
    const vulnerabilityIds: string[] = [];
    const listVulnerabilityNames = async (operator: string) => {
      const queryResult = await queryAsAdmin({
        query: VULNERABILITY_LIST_QUERY,
        variables: {
          filters: {
            mode: 'and',
            filters: [
              { key: 'name', operator: 'eq', values: vulnerabilityNames, mode: 'or' },
              { key: 'x_opencti_cvss_base_score', operator, values: [], mode: 'or' },
            ],
            filterGroups: [],
          },
        },
      });
      return queryResult.data?.vulnerabilities.edges.map((n: NamedNodeEdge) => n.node.name).sort();
    };
    try {
      for (let i = 0; i < vulnerabilitiesToCreate.length; i += 1) {
        const created = await queryAsAdmin({ query: VULNERABILITY_CREATE_QUERY, variables: { input: vulnerabilitiesToCreate[i] } });
        vulnerabilityIds.push(created.data?.vulnerabilityAdd.id);
      }
      // x_opencti_cvss_base_score is empty
      expect(await listVulnerabilityNames('nil')).toEqual(['NumericNilVulnerabilityWithoutScore']);
      // x_opencti_cvss_base_score is not empty
      expect(await listVulnerabilityNames('not_nil')).toEqual(['NumericNilVulnerabilityWithScore', 'NumericNilVulnerabilityWithZeroScore']);
    } finally {
      for (let i = 0; i < vulnerabilityIds.length; i += 1) {
        await queryAsAdmin({ query: VULNERABILITY_DELETE_QUERY, variables: { id: vulnerabilityIds[i] } });
      }
    }
  });
  it('should list entities according to filters: aggregation with filters', async () => {
    // count the number of entities with each marking
    const distributionArgs = {
      field: ID_INTERNAL,
      isTo: true,
      operation: 'count',
      relationship_type: [RELATION_OBJECT_MARKING],
      fromTypes: [ENTITY_TYPE_CONTAINER_REPORT],
      toRole: 'object-marking_to',
      toTypes: [ENTITY_TYPE_MARKING_DEFINITION],
    };
    const distribution = await distributionRelations(testContext, ADMIN_USER, distributionArgs);
    // there are 4 markings involved in a relationship with a report: the 3 markings created + the marking of the report in DATA-TEST-STIX2_v2
    expect(distribution.length).toEqual(4);
    const distributionCount = new Map(distribution.map((n) => [n.label, n.value])); // Map<marking internal_id, count>
    expect(distributionCount.get(marking1Id)).toEqual(2); // marking1 is used 2 times (in Report1 and Report4)
    expect(distributionCount.get(marking2Id)).toEqual(3); // marking2 is used 3 times
    expect(distributionCount.get(marking3Id)).toEqual(1); // marking3 is used 1 time (in Report4)
  });
  it('should list entities according to filters: filters with multi keys', async () => {
    // (name = Report1) OR (description = Report1)
    const queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: ['name', 'lang'], // the keys should have the same type and format
              operator: 'eq',
              values: ['Report1'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(2);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report2')).toBeTruthy();
  });
  it('should list entities according to filters: combinations of operators and modes with entity_type filter', async () => {
    // objective: test the correct injection of parent types
    // (entity_type is empty)
    let queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'nil',
              values: [],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0);
    // (entity_type = Malware)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_MALWARE],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(2);
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_MALWARE],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(2);
    // (entity_type = Report OR container)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_CONTAINER],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(9); // 9 containers: 5 reports in this file + 1 report, 1 note, 1 observed-data, 1 opinion in DATA-TEST-STIXv2_v2
    // (entity_type = Report AND container)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_CONTAINER],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(6); // 5 reports created in this file + 1 report in DATA-TEST-STIXv2_v2
    // (entity_type = Report AND Container AND Stix-Core-Object)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ABSTRACT_STIX_CORE_OBJECT, ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_CONTAINER],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(6); // 5 reports created in this file + 1 report in DATA-TEST-STIXv2_v2
    // (entity_type = Report AND Container AND Internal-Object)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_CONTAINER, ABSTRACT_INTERNAL_OBJECT],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0); // reports are not internal objects
    // (entity_type = Malware OR Software)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_MALWARE, 'Software'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(3); // 2 malware + 1 software (in DATA-TEST-STIX2_v2.json)
    // (entity_type = Malware) OR (entity_type = Software)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_MALWARE],
              mode: 'or',
            },
          ],
          filterGroups: [
            {
              mode: 'or',
              filters: [
                {
                  key: 'entity_type',
                  operator: 'eq',
                  values: ['Software'],
                  mode: 'or',
                },
              ],
              filterGroups: [],
            },
          ],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(3); // 2 malware + 1 software (in DATA-TEST-STIX2_v2.json)
    // (entity_type = Malware AND Software)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_MALWARE, 'Software'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0);
    // (entity_type = Malware) AND (entity_type = Software)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'entity_type',
              operator: 'eq',
              values: [ENTITY_TYPE_MALWARE],
              mode: 'and',
            },
          ],
          filterGroups: [
            {
              mode: 'and',
              filters: [
                {
                  key: 'entity_type',
                  operator: 'eq',
                  values: ['Software'],
                  mode: 'and',
                },
              ],
              filterGroups: [],
            },
          ],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0);
    // (entity_type != Malware OR != Software)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'entity_type',
              operator: 'not_eq',
              values: [ENTITY_TYPE_MALWARE, 'Software'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    const entitiesNumber = queryResult.data?.globalSearch.edges.length; // all the entities
    // (entity_type != Malware AND != Software)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [
            {
              key: 'entity_type',
              operator: 'not_eq',
              values: [ENTITY_TYPE_MALWARE, 'Software'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    const entitiesNumberWithoutMalwaresAndSoftware = queryResult.data?.globalSearch.edges.length; // all the entities except Malwares and Softwares
    expect(entitiesNumber - entitiesNumberWithoutMalwaresAndSoftware).toEqual(3); // 2 malwares + 1 software
    // (entity_type != Report AND != Container)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'not_eq',
              values: [ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_CONTAINER],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    const entitiesExceptContainerNumber = queryResult.data?.globalSearch.edges.length; // all the entities that are not containers
    // (entity_type != Report OR != Container)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'entity_type',
              operator: 'not_eq',
              values: [ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_CONTAINER],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    const entitiesExceptReportsNumber = queryResult.data?.globalSearch.edges.length; // all the entities that are not reports
    expect(entitiesExceptReportsNumber - entitiesExceptContainerNumber).toEqual(3); // number of containers that are not reports: 3 = 1 note, 1 observed-data, 1 opinion
  });
  it('should list entities according to filters: combinations of operators and modes with the special filter key \'id\'', async () => {
    // (id(stix/internal/standard) = standard-XX OR standard-YY)
    let queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: IDS_FILTER,
              operator: 'eq',
              values: ['course-of-action--ae56a49d-5281-45c5-ab95-70a1439c338e', 'attack-pattern--2fc04aa5-48c1-49ec-919a-b88241ef1d17'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(2);
    // (id(stix/internal/standard) = internal-XX OR stix-XX)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: IDS_FILTER,
              operator: 'eq',
              values: [report1InternalId, report1StixId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(1);
    // (id(stix/internal/standard) = internal-XX AND stix-XX) -> not supported
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: IDS_FILTER,
              operator: 'eq',
              values: [report1InternalId, report1StixId],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.errors?.[0].message).toEqual('Unsupported filter: \'And\' operator between values of a filter with key = \'ids\' is not supported');
  });
  it('should list entities according to filters: combinations of operators and modes with the special filter key \'source_reliability\'', async () => {
    let queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: undefined,
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(47);
    // (source_reliability is empty)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(36); // 47 entities - 11 entities with a source reliability = 36
    // (source_reliability is not empty)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'not_nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(11); // 11 entities with a source reliability
    // (source_reliability = A - Completely reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'eq',
              values: ['A - Completely reliable'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(6);
    // (source_reliability != A - Completely reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'not_eq',
              values: ['A - Completely reliable'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(41); // 47 entities - 6 entities with source reliability equals to A = 41
    // (source_reliability = A - Completely reliable OR B - Usually reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'eq',
              values: ['A - Completely reliable', 'B - Usually reliable'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(11); // 6 entities with source_reliability A + 5 with source_reliability B
    // (source_reliability = A - Completely reliable AND B - Usually reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'eq',
              values: ['A - Completely reliable', 'B - Usually reliable'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0);
    // (source_reliability != A - Completely reliable AND != B - Usually reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'not_eq',
              values: ['A - Completely reliable', 'B - Usually reliable'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    const numberOfEntitiesWithSourceReliabilityNotAAndNotB = queryResult.data?.globalSearch.edges.length;
    // (source_reliability != A - Completely reliable OR != B - Usually reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: SOURCE_RELIABILITY_FILTER,
              operator: 'not_eq',
              values: ['A - Completely reliable', 'B - Usually reliable'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    const numberOfEntitiesWithSourceReliabilityNotAOrNotB = queryResult.data?.globalSearch.edges.length;
    expect(numberOfEntitiesWithSourceReliabilityNotAOrNotB - numberOfEntitiesWithSourceReliabilityNotAAndNotB).toEqual(11); // number of entities with source_reliability A or B
  });
  it('should list entities according to filters: combinations of operators and modes with the special filter key \'computed_reliability\'', async () => {
    // (computed_reliability is empty)
    let queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: COMPUTED_RELIABILITY_FILTER,
              operator: 'nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(34); // 47 - 11 with a source reliability - 2 with a reliability (and no source reliability) = 34
    // (computed_reliability is not empty)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: COMPUTED_RELIABILITY_FILTER,
              operator: 'not_nil',
              values: [],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(13); // 11 entities with a source reliability + 2 entities with a reliability = 13
    // (computed_reliability = A - Completely reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: COMPUTED_RELIABILITY_FILTER,
              operator: 'eq',
              values: ['A - Completely reliable'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(7); // 6 entities with source reliability A + 1 entity with reliability A
    // (computed_reliability = A - Completely reliable OR B - Usually reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: COMPUTED_RELIABILITY_FILTER,
              operator: 'eq',
              values: ['A - Completely reliable', 'B - Usually reliable'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(13); // 6 with source_reliability A + 3 with source_reliability B + 1 with reliability A + 1 with reliability B
    // (computed_reliability = A - Completely reliable AND B - Usually reliable)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'or',
          filters: [
            {
              key: COMPUTED_RELIABILITY_FILTER,
              operator: 'eq',
              values: ['A - Completely reliable', 'B - Usually reliable'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0);
  });
  it('should list entities according to filters: filters with a relationship_type key', async () => {
    // (objects = internal-id-of-a-location)
    let queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'objects',
              operator: 'eq',
              values: [locationInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(1); // 1 report contains this location
    // (targets = internal-id-of-a-location)
    queryResult = await queryAsAdmin({
      query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'targets',
              operator: 'eq',
              values: [locationInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(1); // 1 intrusion-set targets this location
    expect(queryResult.data?.globalSearch.edges[0].node.id).toEqual(intrusionSetInternalId);
  });
  it('should search relationships with globalSearchWithRelationships only, globalSearch being unchanged', async () => {
    const relationshipsFilters = {
      mode: 'and',
      filters: [{ key: 'entity_type', operator: 'eq', values: [ABSTRACT_STIX_CORE_RELATIONSHIP], mode: 'or' }],
      filterGroups: [],
    };
    // globalSearch still returns only stix core objects: nothing for relationships
    const legacyResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: relationshipsFilters } });
    expect(legacyResult.data?.globalSearch.edges.length).toEqual(0);
    // without an id search nor explicit types, globalSearchWithRelationships returns the stix core objects of globalSearch only
    const filteredResult = await queryAsAdmin({ query: LIST_WITH_RELATIONSHIPS_QUERY, variables: { filters: relationshipsFilters } });
    expect(filteredResult.data?.globalSearchWithRelationships.edges.length).toEqual(0);
    const objectsResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: undefined } });
    const allResult = await queryAsAdmin({ query: LIST_WITH_RELATIONSHIPS_QUERY, variables: { filters: undefined } });
    expect(allResult.data?.globalSearchWithRelationships.edges.length).toEqual(objectsResult.data?.globalSearch.edges.length);
    // explicit types are honored: 2 malwares, and the 24 relationships when asking for the abstract relationship type
    const malwaresResult = await queryAsAdmin({ query: LIST_WITH_RELATIONSHIPS_QUERY, variables: { types: [ENTITY_TYPE_MALWARE] } });
    expect(malwaresResult.data?.globalSearchWithRelationships.edges.length).toEqual(2);
    const typedRelationshipsResult = await queryAsAdmin({ query: LIST_WITH_RELATIONSHIPS_QUERY, variables: { types: [ABSTRACT_STIX_CORE_RELATIONSHIP] } });
    const relationshipNodes = typedRelationshipsResult.data?.globalSearchWithRelationships.edges.map((e: { node: { relationship_type: string } }) => e.node);
    expect(relationshipNodes.length).toEqual(24);
    expect(relationshipNodes.every((n: { relationship_type: string }) => !!n.relationship_type)).toEqual(true);
  });
  it('should search a relationship by its id, without returning the relationships of an entity searched by id or name', async () => {
    type SearchNode = {
      id: string;
      standard_id: string;
      entity_type: string;
      relationship_type?: string;
      from?: { id: string; standard_id: string; representative: { main: string } };
      to?: { id: string };
    };
    const search = async (searchTerm: string): Promise<SearchNode[]> => {
      const result = await queryAsAdmin({ query: LIST_WITH_RELATIONSHIPS_QUERY, variables: { search: searchTerm } });
      return result.data?.globalSearchWithRelationships.edges.map((e: { node: SearchNode }) => e.node);
    };
    const relationshipsResult = await queryAsAdmin({ query: LIST_WITH_RELATIONSHIPS_QUERY, variables: { types: [ABSTRACT_STIX_CORE_RELATIONSHIP] } });
    const relationship: SearchNode = relationshipsResult.data?.globalSearchWithRelationships.edges
      .map((e: { node: SearchNode }) => e.node)
      .find((n: SearchNode) => !!n.from?.standard_id);
    const entity = relationship.from as NonNullable<SearchNode['from']>;
    const isConnectedToEntity = (n: SearchNode) => n.from?.id === entity.id || n.to?.id === entity.id;
    // the STIX id or the internal id of a relationship: the relationship comes first
    expect((await search(relationship.standard_id))[0].id).toEqual(relationship.id);
    expect((await search(relationship.id))[0].id).toEqual(relationship.id);
    // the STIX id of an entity: the entity comes first, its relationships are not returned through their connections
    const entityIdResults = await search(entity.standard_id);
    expect(entityIdResults[0].id).toEqual(entity.id);
    expect(entityIdResults.some(isConnectedToEntity)).toEqual(false);
    // a keyword (the entity name): no relationship at all
    const nameResults = await search(entity.representative.main);
    expect(nameResults.some((n) => n.id === entity.id)).toEqual(true);
    expect(nameResults.some((n) => !!n.relationship_type)).toEqual(false);
  });
  it(`should list relationships according to filters: combinations of operators and modes with the special filter keys ${INSTANCE_RELATION_TYPES_FILTER}, ${RELATION_FROM_TYPES_FILTER}, ${RELATION_TO_TYPES_FILTER}`, async () => {
    // all stix core relationships
    let queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: undefined,
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(24); // 24 stix core relationships
    // (fromOrToTypes = Malware)
    // <-> fromType = Malware OR toType = Malware
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'eq',
              values: ['Malware'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(4); // 4 relationship with fromType = Malware or toType = Malware
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_TYPES_FILTER,
              operator: 'eq',
              values: ['Malware'],
              mode: 'or',
            },
            {
              key: RELATION_TO_TYPES_FILTER,
              operator: 'eq',
              values: ['Malware'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(4); // 4 relationship with fromType = Malware or toType = Malware
    // (fromOrToTypes != Malware-Analysis)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'not_eq',
              values: ['Malware-Analysis'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    // 24 relationships - 1 relationship (relationship--642f6fca-6c5a-495c-9419-9ee0a4a599ee) involving a Malware-Analysis
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(23);
    // (fromTypes != Malware-Analysis)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_TYPES_FILTER,
              operator: 'not_eq',
              values: ['Malware-Analysis'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    // 24 relationships - 1 relationship (relationship--642f6fca-6c5a-495c-9419-9ee0a4a599ee) with a Malware-Analysis as source ref
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(23);
    // (fromTypes = Malware)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_TYPES_FILTER,
              operator: 'eq',
              values: ['Malware'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(2); // 2 relationships with a Malware as source ref
    // (fromTypes = Malware OR Malware-Analysis)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_TYPES_FILTER,
              operator: 'eq',
              values: ['Malware', 'Malware-Analysis'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(3); // 2 relationships with a Malware as source ref + 1 with Malware-Analysis
    // (fromTypes = Malware AND Malware-Analysis)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_TYPES_FILTER,
              operator: 'eq',
              values: ['Malware', 'Malware-Analysis'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(0); // 0 relationships with a Malware and a Malware-Analysis as source ref
    // (toTypes != Malware-Analysis)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_TO_TYPES_FILTER,
              operator: 'not_eq',
              values: ['Malware-Analysis'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(24); // all the relationships have no malware analysis as target ref
    // (fromOrToTypes = Attack-Pattern OR Malware)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'eq',
              values: ['Attack-Pattern', 'Malware'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(5);
    // (fromOrToTypes = Attack-Pattern AND Malware)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'eq',
              values: ['Attack-Pattern', 'Malware'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(2);
    // (fromOrToTypes != Attack-Pattern AND Malware)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'not_eq',
              values: ['Attack-Pattern', 'Malware'],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(19); // (24 relationships) - (5 relationships involving malware or attack pattern) = 19
    // (fromOrToTypes is empty)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'nil',
              values: [],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(0);
    // (fromOrToId is empty)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_FILTER,
              operator: 'nil',
              values: [],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(0);
    // (fromOrToTypes is not empty)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_TYPES_FILTER,
              operator: 'not_nil',
              values: [],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(24);
    // (fromOrToId is not empty)
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: INSTANCE_RELATION_FILTER,
              operator: 'not_nil',
              values: [],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(24);
  });
  it(`should list relationships according to filters: combinations of operators and modes with the special filter keys ${RELATION_FROM_FILTER} and ${RELATION_TO_FILTER}`, async () => {
    // fromId is empty
    let queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'nil',
              values: [],
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(0); // no relationships have no source entity
    // fromId is not empty
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'not_nil',
              values: [],
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(24); // all the relationships (ie 24) have a source entity
    // fromId = locationId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'eq',
              values: [locationInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(1); // 1 relationship with this location as source
    // fromId != locationId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'not_eq',
              values: [locationInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(23); // 24 relationships - 1 relationship with this location as source
    // fromId = locationId OR intrusionSetId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'eq',
              values: [locationInternalId, intrusionSetInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(4); // 1 relationship with the location as source + 3 relationships with the intrusion set as source
    // fromId != locationId AND != intrusionSetId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'not_eq',
              values: [locationInternalId, intrusionSetInternalId],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(20); // 24 relationships - 4 relationship with the location or the intrusion set as source
    // fromId = locationId AND intrusionSetId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_FROM_FILTER,
              operator: 'eq',
              values: [locationInternalId, intrusionSetInternalId],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(0); // 0 relationship with both a location and an intrusion set as source
    // toId = locationId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_TO_FILTER,
              operator: 'eq',
              values: [locationInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(1); // 1 relationship with this location as target
    // toId = locationId OR intrusionSetId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_TO_FILTER,
              operator: 'eq',
              values: [locationInternalId, intrusionSetInternalId],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(3); // 1 relationship with the location as target + 2 relationships with the intrusion set as target
    // toId = locationId AND intrusionSetId
    queryResult = await queryAsAdmin({
      query: RELATIONSHIP_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: RELATION_TO_FILTER,
              operator: 'eq',
              values: [locationInternalId, intrusionSetInternalId],
              mode: 'and',
            },
          ],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.stixCoreRelationships.edges.length).toEqual(0); // 0 relationship with both a location and an intrusion set as target
  });
  it('should list entities according to filters: filters with not supported keys', async () => {
    // bad_filter_key = XX
    const queryResult = await queryAsAdmin({ query: LIST_QUERY,
      variables: {
        first: 20,
        filters: {
          mode: 'or',
          filters: [
            {
              key: 'bad_filter_key',
              operator: 'eq',
              values: ['Report'],
              mode: 'or',
            },
          ],
          filterGroups: [],
        },
      } });
    expect(queryResult.errors?.length).toEqual(1);
  });
  it('should list entities according to search filters with trunc word', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'description',
            // Look for this description value 'Report for testing purposes (random data).'
            values: ['rt for testing purposes (rando'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should list entities according to search filters with trunc word and unordered', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'description',
            // Look for this description value 'Report for testing purposes (random data).'
            values: ['for rt testing (rando purposes '],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should not find entities according to search filters with trunc word and double quote', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'description',
            // Look for this description value'Report for testing purposes (random data).'
            values: ['"rt for testing purposes (rando"'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(0);
  });
  it('should find entities according to search filters with double quote', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'description',
            // Look for this description value'Report for testing purposes (random data).'
            values: ['"for testing purposes"'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should not find any entities according to search filters which is not in any description', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'description',
            values: ['Abracadabra'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(0);
  });
  it('should find entities according to search filters with one existing word and another word which is not present in any description', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'description',
            values: ['Abracadabra report'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(3);
  });
  it('should find entities according to search filters on short string', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'name',
            // Look for this name value 'A demo report for testing purposes'
            values: ['port for testi'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should find entities according to search filters on unordered short string', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'name',
            // Look for this name value 'A demo report for testing purposes'
            values: ['testi port for'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should not find entities according to search filters on trunc short string and double quotes', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'name',
            // Look for this name value 'A demo report for testing purposes'
            values: ['"eport for tes"'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(0);
  });
  it('should find entities according to search filters on short string with double quotes', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'name',
            // Look for this name value 'A demo report for testing purposes'
            values: ['"report for testing"'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should not find any entities according to search filters on abracadra', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'name',
            values: ['abracadra'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(0);
  });
  it('should find one entity according to search filters on abracadra and testing', async () => {
    const queryResult = await queryAsAdmin({ query: REPORT_LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'name',
            values: ['abracadra testing'],
            operator: 'search',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
  });
  it('should list entities according to relative date time range filters', async () => {
    // published within [18 months ago, 3 months ago]
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'published',
            values: [isoMonthsAgo(18), isoMonthsAgo(3)],
            operator: 'within',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(3); // report1, report2, report4
    // published within last 3 years and now
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'published',
            values: ['now-3y', 'now'],
            operator: 'within',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(4); // the reports published in the last 3 years: report1, report2, report4, report5
  });
  it('should list entities according filters with only_eq_to operator', async () => {
    // only_eq_to operator with several filter keys: not supported
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: ['report_types', 'name'],
            values: ['internal-report'],
            operator: 'only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.errors?.[0].message).toEqual('Filter must have only one field');
    // report_types only_eq_to internal-report
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'report_types',
            values: ['internal-report'],
            operator: 'only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
    expect(queryResult.data?.reports.edges[0].node.name).toEqual('Report3');
    // marking only_eq_to marking2 (to test only_eq_to with a relation ref filter)
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'objectMarking',
            values: [marking2Id],
            operator: 'only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
    expect(queryResult.data?.reports.edges[0].node.name).toEqual('Report2');
    // report_types only_eq_to internal-report OR threat-report
    // It corresponds to the reports with report_types exactly equal to ['internal-report'] or to ['threat-report']
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'report_types',
            values: ['internal-report', 'threat-report'],
            operator: 'only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(3);
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeTruthy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeTruthy();
    // marking only_eq_to marking1 AND marking2
    // It corresponds to the reports with exactly 2 markings, one being marking1 and the other being marking2
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'objectMarking',
            values: [marking1Id, marking2Id],
            operator: 'only_eq_to',
            mode: 'and',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(1);
    expect(queryResult.data?.reports.edges[0].node.name).toEqual('Report1');
  });
  it('should list entities according filters with not_only_eq_to operator', async () => {
    // not_only_eq_to operator with several filter keys: not supported
    let queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: ['report_types', 'name'],
            values: ['internal-report'],
            operator: 'not_only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.errors?.[0].message).toEqual('Filter must have only one field');
    // reports with report_types not_only_eq_to internal-report
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'report_types',
            values: ['internal-report'],
            operator: 'not_only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(5); // 6 reports - 1 report with report_types only equal to internal-report (report3)
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeFalsy();
    // report_types not_only_eq_to internal-report OR threat-report
    // It corresponds to the reports WITHOUT report_types exactly equal to ['internal-report'] or to ['threat-report']
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'report_types',
            values: ['internal-report', 'threat-report'],
            operator: 'not_only_eq_to',
            mode: 'or',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(3); // 6 reports - 3 reports with report_types only equal to ['internal-report'] or to ['threat-report']
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report3')).toBeFalsy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeFalsy();
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('A demo report for testing purposes')).toBeFalsy();
    // marking not_only_eq_to marking1 AND marking2
    // It corresponds to the reports WITHOUT exactly 2 markings, one being marking1 and the other being marking2
    queryResult = await queryAsAdmin({
      query: REPORT_LIST_QUERY,
      variables: {
        first: 10,
        filters: {
          mode: 'and',
          filters: [{
            key: 'objectMarking',
            values: [marking1Id, marking2Id],
            operator: 'not_only_eq_to',
            mode: 'and',
          }],
          filterGroups: [],
        },
      },
    });
    expect(queryResult.data?.reports.edges.length).toEqual(5); // 6 reports - 1 report matching only_eq_to marking1 AND and marking2 (report1)
    expect(queryResult.data?.reports.edges.map((n: NamedNodeEdge) => n.node.name).includes('Report1')).toBeFalsy();
  });

  it('should test environment deleted', async () => {
    const DELETE_REPORT_QUERY = gql`
        mutation reportDelete($id: ID!) {
            reportEdit(id: $id) {
                delete
            }
        }
    `;
    const DELETE_MARKING_QUERY = gql`
        mutation markingDefinitionDelete($id: ID!) {
            markingDefinitionEdit(id: $id) {
                delete
            }
        }
    `;
    // Delete the reports
    await queryAsAdmin({
      query: DELETE_REPORT_QUERY,
      variables: { id: report1InternalId },
    });
    await queryAsAdmin({
      query: DELETE_REPORT_QUERY,
      variables: { id: report2InternalId },
    });
    await queryAsAdmin({
      query: DELETE_REPORT_QUERY,
      variables: { id: report3InternalId },
    });
    await queryAsAdmin({
      query: DELETE_REPORT_QUERY,
      variables: { id: report4InternalId },
    });
    await queryAsAdmin({
      query: DELETE_REPORT_QUERY,
      variables: { id: report5InternalId },
    });
    await queryAsAdmin({
      query: DELETE_MARKING_QUERY,
      variables: { id: marking1Id },
    });
    await queryAsAdmin({
      query: DELETE_MARKING_QUERY,
      variables: { id: marking2Id },
    });
    await queryAsAdmin({
      query: DELETE_MARKING_QUERY,
      variables: { id: marking3Id },
    });
    // Verify is no longer found
    let queryResult;
    queryResult = await queryAsAdmin({ query: READ_REPORT_QUERY, variables: { id: report1StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.report).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_REPORT_QUERY, variables: { id: report2StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.report).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_REPORT_QUERY, variables: { id: report3StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.report).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_REPORT_QUERY, variables: { id: report4StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.report).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_REPORT_QUERY, variables: { id: report5StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.report).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_MARKING_QUERY, variables: { id: marking1StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.markingDefinition).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_MARKING_QUERY, variables: { id: marking2StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.markingDefinition).toBeNull();
    queryResult = await queryAsAdmin({ query: READ_MARKING_QUERY, variables: { id: marking3StixId } });
    expect(queryResult).not.toBeNull();
    expect(queryResult.data?.markingDefinition).toBeNull();
  });

  it('should list scos with bulk search keyword filter', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: BULK_SEARCH_KEYWORDS_FILTER,
            values: ['france', 'test', 'azerty'],
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(2); // one country with 'France' name + 1 observable with 'azerty' value
  });
});

describe('Complex filters regarding of for elastic queries', () => {
  it('should list entities using basic regarding of filter', async () => {
    const generateFilters = (withRegardingOf = true, regardingOfOperator = 'eq', mainMode = 'and') => {
      return {
        mode: mainMode,
        filters: [
          {
            key: 'entity_type',
            values: ['Malware', 'Intrusion-Set'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [
          {
            mode: 'and',
            filters: withRegardingOf ? [
              {
                key: 'regardingOf',
                operator: regardingOfOperator,
                values: [
                  {
                    key: 'relationship_type',
                    values: ['uses'],
                  },
                ],
                mode: 'or',
              },
            ] : [],
            filterGroups: [],
          },
        ],
      };
    };
    const baseQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false) } });
    const globalCount = baseQueryResult.data?.globalSearch.edges.length;
    expect(globalCount).toEqual(3);
    const eqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq') } });
    expect(eqQueryResult.data?.globalSearch.edges.length).toEqual(2);
    expect(eqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(eqQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    const eqOrQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq', 'or') } });
    expect(eqOrQueryResult.data?.globalSearch.edges.length).toEqual(5);
    // Note: T1369 attack pattern's standard_id (5d51528f-...) now sorts before T1368 (b7f107ad-...)
    // after x_mitre_id was made case-insensitive (#16132), hence the edges[0]/[1] swap vs previous values.
    expect(eqOrQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('attack-pattern--5d51528f-84fc-575c-a120-1dd45f0836e5');
    expect(eqOrQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('attack-pattern--b7f107ad-4327-5546-8eaf-d4139cd57498');
    expect(eqOrQueryResult.data?.globalSearch.edges[2].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(eqOrQueryResult.data?.globalSearch.edges[3].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    expect(eqOrQueryResult.data?.globalSearch.edges[4].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    const notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    expect(notEqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    const notEqOrQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq', 'or') } });
    expect(notEqOrQueryResult.data?.globalSearch.edges.length).toEqual(40);
  });
  it('should list entities using complex regarding of filter', async () => {
    const attackPattern = await storeLoadById(testContext, ADMIN_USER, 'attack-pattern--2fc04aa5-48c1-49ec-919a-b88241ef1d17', ENTITY_TYPE_ATTACK_PATTERN);
    const generateFilters = (withRegardingOf = true, regardingOfOperator = 'eq', mainMode = 'and') => {
      return {
        mode: mainMode,
        filters: [
          {
            key: 'entity_type',
            values: ['Malware', 'Intrusion-Set'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: withRegardingOf ? [
          {
            mode: 'and',
            filters: [
              {
                key: 'regardingOf',
                operator: regardingOfOperator,
                values: [
                  { key: 'id', values: [attackPattern.internal_id] },
                  { key: 'relationship_type', values: ['uses'] },
                  { key: 'direction_forced', values: [false] },
                ],
                mode: 'or',
              },
            ],
            filterGroups: [],
          },
        ] : [],
      };
    };
    const baseQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false) } });
    const globalCount = baseQueryResult.data?.globalSearch.edges.length;
    expect(globalCount).toEqual(3);
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq') } });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(1);
    expect(queryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    const queryEqOrResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq', 'or') } });
    expect(queryEqOrResult.data?.globalSearch.edges.length).toEqual(3);
    const notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(2);
    expect(notEqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(notEqQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    const notEqOrQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq', 'or') } });
    expect(notEqOrQueryResult.data?.globalSearch.edges.length).toEqual(42);
  });
  it('should list entities using complex regarding of filter with force direction', async () => {
    const attackPattern = await storeLoadById(testContext, ADMIN_USER, 'attack-pattern--2fc04aa5-48c1-49ec-919a-b88241ef1d17', ENTITY_TYPE_ATTACK_PATTERN);
    const generateFilters = (reverse: boolean, withRegardingOf = true, regardingOfOperator = 'eq', mainMode = 'and') => {
      return {
        mode: mainMode,
        filters: [
          {
            key: 'entity_type',
            values: ['Malware', 'Intrusion-Set'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: withRegardingOf ? [
          {
            mode: 'and',
            filters: [
              {
                key: 'regardingOf',
                operator: regardingOfOperator,
                values: [
                  { key: 'id', values: [attackPattern.internal_id] },
                  { key: 'relationship_type', values: ['uses'] },
                  { key: 'direction_forced', values: [true] },
                  { key: 'direction_reverse', values: [reverse] },
                ],
                mode: 'or',
              },
            ],
            filterGroups: [],
          },
        ] : [],
      };
    };
    const baseQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false, false) } });
    const globalCount = baseQueryResult.data?.globalSearch.edges.length;
    expect(globalCount).toEqual(3);
    // reverse = true
    const queryResultReverse = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, true, 'eq') } });
    expect(queryResultReverse.data?.globalSearch.edges.length).toEqual(1);
    expect(queryResultReverse.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    const queryResultReverseOr = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, true, 'eq', 'or') } });
    expect(queryResultReverseOr.data?.globalSearch.edges.length).toEqual(3);
    const notEqQueryResultReverse = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, true, 'not_eq') } });
    expect(notEqQueryResultReverse.data?.globalSearch.edges.length).toEqual(2);
    expect(notEqQueryResultReverse.data?.globalSearch.edges[0].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(notEqQueryResultReverse.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    // reverse = false
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false, true, 'eq') } });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(0); // 0 instead of 1 because of the reverse that implies a post filtering
    const queryResultOr = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false, true, 'eq', 'or') } });
    expect(queryResultOr.data?.globalSearch.edges.length).toEqual(3);
    const notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false, true, 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(2); // 2 here as post filtering is not applied on not_eq
    expect(notEqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(notEqQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
  });
  it('should list entities using basic regarding of dynamic filter', async () => {
    const generateFilters = (withRegardingOf = true, regardingOfOperator = 'eq', mainMode = 'and') => {
      return {
        mode: mainMode,
        filters: [
          {
            key: 'entity_type',
            values: ['Malware'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: withRegardingOf ? [
          {
            mode: 'and',
            filters: [
              {
                key: 'dynamicRegardingOf',
                operator: regardingOfOperator,
                values: [
                  {
                    key: 'dynamic',
                    values: [
                      {
                        mode: 'and',
                        filters: [
                          {
                            key: 'entity_type',
                            operator: 'eq',
                            values: [ENTITY_TYPE_ATTACK_PATTERN],
                            mode: 'or',
                          },
                        ],
                        filterGroups: [],
                      },
                    ],
                  },
                  {
                    key: 'relationship_type',
                    values: ['uses'],
                  },
                ],
                mode: 'or',
              },
            ],
            filterGroups: [],
          },
        ] : [],
      };
    };
    const baseQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false) } });
    const globalCount = baseQueryResult.data?.globalSearch.edges.length;
    expect(globalCount).toEqual(2);
    const queryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq') } });
    expect(queryResult.data?.globalSearch.edges.length).toEqual(1);
    expect(queryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    const queryResultOr = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq', 'or') } });
    expect(queryResultOr.data?.globalSearch.edges.length).toEqual(2);
    const notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    expect(notEqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    const notEqOrQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq', 'or') } });
    expect(notEqOrQueryResult.data?.globalSearch.edges.length).toEqual(42);
  });
  it('should list entities using multi relationships regarding of filter', async () => {
    const generateFilters = (withRegardingOf = true, relationships: string[] = [], regardingOfOperator = 'eq', mainMode = 'and') => {
      return {
        mode: mainMode,
        filters: [
          {
            key: 'entity_type',
            values: ['Malware'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [
          {
            mode: 'and',
            filters: withRegardingOf ? [
              {
                key: 'regardingOf',
                operator: regardingOfOperator,
                values: [
                  {
                    key: 'relationship_type',
                    values: relationships,
                  },
                ],
                mode: 'or',
              },
            ] : [],
            filterGroups: [],
          },
        ],
      };
    };
    const baseQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false) } });
    const globalCount = baseQueryResult.data?.globalSearch.edges.length;
    expect(globalCount).toEqual(2);
    // Paradise Ransomware / malware--faa5b705-cf44-4e50-8472-29e5fec43c3c [standard_id = malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714]
    // - uses > attack-pattern--489a7797-01c3-4706-8cd1-ec56a9db3adc
    // - uses > attack-pattern--2fc04aa5-48c1-49ec-919a-b88241ef1d17
    // - intrusion-set--18854f55-ac7c-4634-bd9a-352dd07613b7 < uses
    // Spelevo EK / malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88 [standard_id = malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85]
    // - related-to > malware-analysis--8fd6fcd4-81a9-4937-92b8-4e1cbe68f263"
    let eqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, ['uses'], 'eq') } });
    expect(eqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    const eqOrQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, ['uses'], 'eq', 'or') } });
    expect(eqOrQueryResult.data?.globalSearch.edges.length).toEqual(5);
    // Same edges[0]/[1] swap as above: T1369 (5d51528f-...) sorts before T1368 (b7f107ad-...) after #16132.
    expect(eqOrQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('attack-pattern--5d51528f-84fc-575c-a120-1dd45f0836e5');
    expect(eqOrQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('attack-pattern--b7f107ad-4327-5546-8eaf-d4139cd57498');
    expect(eqOrQueryResult.data?.globalSearch.edges[2].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(eqOrQueryResult.data?.globalSearch.edges[3].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    expect(eqOrQueryResult.data?.globalSearch.edges[4].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    eqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, ['uses', 'related-to'], 'eq') } });
    expect(eqQueryResult.data?.globalSearch.edges.length).toEqual(2);
    expect(eqQueryResult.data?.globalSearch.edges[0].node.representative.main).toEqual('Paradise Ransomware');
    expect(eqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    expect(eqQueryResult.data?.globalSearch.edges[1].node.representative.main).toEqual('Spelevo EK');
    expect(eqQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    let notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, ['uses', 'related-to'], 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(0);
    notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, ['uses'], 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    expect(notEqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
  });
  it('should list entities using multi ids regarding of filter', async () => {
    const generateFilters = (withRegardingOf = true, ids: string[] = [], regardingOfOperator = 'eq', mainMode = 'and') => {
      return {
        mode: mainMode,
        filters: [
          {
            key: 'entity_type',
            values: ['Malware'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [
          {
            mode: 'and',
            filters: withRegardingOf ? [
              {
                key: 'regardingOf',
                operator: regardingOfOperator,
                values: [
                  {
                    key: 'id',
                    values: ids,
                  },
                ],
                mode: 'or',
              },
            ] : [],
            filterGroups: [],
          },
        ],
      };
    };
    const baseQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(false) } });
    const globalCount = baseQueryResult.data?.globalSearch.edges.length;
    // console.log(JSON.stringify(baseQueryResult, null, 2));
    expect(globalCount).toEqual(2);
    // Paradise Ransomware / malware--faa5b705-cf44-4e50-8472-29e5fec43c3c [standard_id = malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714]
    // - uses > attack-pattern--489a7797-01c3-4706-8cd1-ec56a9db3adc
    // - uses > attack-pattern--2fc04aa5-48c1-49ec-919a-b88241ef1d17
    // - intrusion-set--18854f55-ac7c-4634-bd9a-352dd07613b7 < uses
    // Spelevo EK / malware--c6006dd5-31ca-45c2-8ae0-4e428e712f88 [standard_id = malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85]
    // - related-to > malware-analysis--8fd6fcd4-81a9-4937-92b8-4e1cbe68f263"
    const targetAttack = await storeLoadById(testContext, ADMIN_USER, 'attack-pattern--489a7797-01c3-4706-8cd1-ec56a9db3adc', ENTITY_TYPE_ATTACK_PATTERN);
    let eqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, [targetAttack.internal_id], 'eq') } });
    // console.log(JSON.stringify(eqQueryResult, null, 2));
    expect(eqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    const malwareAnalysis = await storeLoadById(testContext, ADMIN_USER, 'malware-analysis--8fd6fcd4-81a9-4937-92b8-4e1cbe68f263', ENTITY_TYPE_MALWARE_ANALYSIS);
    eqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, [targetAttack.internal_id, malwareAnalysis.internal_id], 'eq') } });
    expect(eqQueryResult.data?.globalSearch.edges.length).toEqual(2);
    expect(eqQueryResult.data?.globalSearch.edges[0].node.representative.main).toEqual('Paradise Ransomware');
    expect(eqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    expect(eqQueryResult.data?.globalSearch.edges[1].node.representative.main).toEqual('Spelevo EK');
    expect(eqQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
    const eqOrQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, [targetAttack.internal_id, malwareAnalysis.internal_id], 'eq', 'or') } });
    expect(eqOrQueryResult.data?.globalSearch.edges.length).toEqual(4);
    let notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, [targetAttack.internal_id], 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, [targetAttack.internal_id, malwareAnalysis.internal_id], 'not_eq') } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(0);
  });
  it('should list entities using regarding of filter with inferred subfilter set to false', async () => {
    const generateFilters = (withRegardingOf = true, regardingOfOperator = 'eq', isInferredSubFilterValue = false) => {
      return {
        mode: 'and',
        filters: [
          {
            key: 'entity_type',
            values: ['Malware', 'Intrusion-Set'],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [
          {
            mode: 'and',
            filters: withRegardingOf ? [
              {
                key: 'regardingOf',
                operator: regardingOfOperator,
                values: [
                  {
                    key: 'relationship_type',
                    values: ['uses'],
                  },
                  {
                    key: 'inferred',
                    values: [isInferredSubFilterValue ? 'true' : 'false'],
                  },
                ],
                mode: 'or',
              },
            ] : [],
            filterGroups: [],
          },
        ],
      };
    };
    // with inferred subfilter value = false
    const eqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'eq', false) } });
    expect(eqQueryResult.data?.globalSearch.edges.length).toEqual(2);
    expect(eqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('intrusion-set--d12c5319-f308-5fef-9336-20484af42084');
    expect(eqQueryResult.data?.globalSearch.edges[1].node.standard_id).toEqual('malware--21c45dbe-54ec-5bb7-b8cd-9f27cc518714');
    const notEqQueryResult = await queryAsAdmin({ query: LIST_QUERY, variables: { filters: generateFilters(true, 'not_eq', false) } });
    expect(notEqQueryResult.data?.globalSearch.edges.length).toEqual(1);
    expect(notEqQueryResult.data?.globalSearch.edges[0].node.standard_id).toEqual('malware--8a4b5aef-e4a7-524c-92f9-a61c08d1cd85');
  });
});

describe('User filter tests', () => {
  const LIST_USERS_QUERY = gql`
    query users(
      $first: Int
      $after: ID
      $orderBy: UsersOrdering
      $orderMode: OrderingMode
      $filters: FilterGroup
      $search: String
    ) {
      users(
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
            name
            user_service_account
          }
        }
      }
    }
  `;
  const authUser = getFakeAuthUser('Platform administrator');
  authUser.capabilities = [{ name: SETTINGS_SET_ACCESSES }];
  const createdUsers: { id: string }[] = [];

  beforeAll(async () => {
    const serviceAccountUser = {
      user_email: 'serviceAccountUser@opencti',
      name: 'Service account',
      user_service_account: true,
      groups: [],
      objectOrganization: [],
    };
    const serviceAccountUserAddResult = await addUser(testContext, authUser, serviceAccountUser);
    const serviceAccountUserCreated = await findById(testContext, authUser, serviceAccountUserAddResult.id);
    createdUsers.push(serviceAccountUserCreated);

    const user = {
      user_email: 'user@opencti',
      name: 'user',
      user_service_account: false,
      groups: [],
      objectOrganization: [],
      password: 'password1',
    };
    const userAddResult = await addUser(testContext, authUser, user);
    const userCreated = await findById(testContext, authUser, userAddResult.id);
    createdUsers.push(userCreated);

    const userBeforeServiceAccount = {
      user_email: 'userBeforeServiceAccount@opencti',
      name: 'userBeforeServiceAccount',
      groups: [],
      objectOrganization: [],
      password: 'password2',
    };
    const userBeforeServiceAccountAddResult = await addUser(testContext, authUser, userBeforeServiceAccount);
    const userBeforeServiceAccountCreated = await findById(testContext, authUser, userBeforeServiceAccountAddResult.id);
    createdUsers.push(userBeforeServiceAccountCreated);
  });
  afterAll(async () => {
    for (let i = 0; i < createdUsers.length; i += 1) {
      const userId = createdUsers[i].id;
      // Delete Users
      await deleteElementById(testContext, authUser, userId, ENTITY_TYPE_USER);
    }
  });

  it('should list one User service account', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_USERS_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'user_service_account',
            values: ['true'],
            operator: 'eq',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.users.edges.length).toEqual(1);
  });
  it('should list Users with no service account', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_USERS_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'user_service_account',
            values: ['false'],
            operator: 'eq',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.users.edges.length).toEqual(TESTING_USERS.length + 1 + 2); // admin + test users + 2 created above
  });
  it('should list Users with no service account', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_USERS_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'user_service_account',
            values: ['true'],
            operator: 'not_eq',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.users.edges.length).toEqual(TESTING_USERS.length + 1 + 2); // admin + test users + 2 created above
  });
  it('should list Users with or without service account === all Users', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_USERS_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'user_service_account',
            values: ['true', 'false'],
            operator: 'eq',
            mode: 'or',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.users.edges.length).toEqual(TESTING_USERS.length + 1 + 3); // admin + test users + 3 created above
  });
  it('should list Users with and without service account === No User', async () => {
    const queryResult = await queryAsAdmin({ query: LIST_USERS_QUERY,
      variables: {
        first: 25,
        filters: {
          mode: 'and',
          filters: [{
            key: 'user_service_account',
            values: ['true', 'false'],
            operator: 'eq',
            mode: 'and',
          }],
          filterGroups: [],
        },
      } });
    expect(queryResult.data?.users.edges.length).toEqual(0);
  });
});
