import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { USER_PARTICIPATE, USER_PLATFORM_ADMIN } from '../../../utils/testQuery';
import { queryAsAdminWithError, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden, queryAsUserWithSuccess } from '../../../utils/testQueryHelper';
import { MARKING_TLP_AMBER } from '../../../../src/schema/identifier';
import { MAX_ROWS } from '../../../../src/modules/dataTableView/dataTableView-attributes';

const ATTRIBUTES_QUERY = gql`
  query dataTableAttributes($entityType: String!) {
    dataTableAttributes(entityType: $entityType) { name sortable }
  }
`;
const VALUES_QUERY = gql`
  query dataTableAttributeValues($ids: [ID!]!, $attributes: [String!]!) {
    dataTableAttributeValues(ids: $ids, attributes: $attributes) {
      entity_id
      values {
        name
        value
        refs {
          ref_id
          entity_type
          name
          color
        }
      }
    }
  }
`;
const ORGANIZATION_ADD = gql`mutation organizationAdd($input: OrganizationAddInput!) { organizationAdd(input: $input) { id } }`;
const ORGANIZATION_DELETE = gql`mutation organizationDelete($id: ID!) { organizationDelete(id: $id) }`;
const KILL_CHAIN_PHASE_ADD = gql`mutation killChainPhaseAdd($input: KillChainPhaseAddInput!) { killChainPhaseAdd(input: $input) { id } }`;
// A list sorted by attributes its query did not accept before the data table views (see dataTableView-ordering).
const MALWARES_SORTED_QUERY = gql`
  query malwaresSorted($orderBy: MalwaresOrdering, $orderMode: OrderingMode, $search: String) {
    malwares(orderBy: $orderBy, orderMode: $orderMode, search: $search, first: 10) { edges { node { name } } }
  }
`;

const KILL_CHAIN_PHASE_DELETE = gql`mutation killChainPhaseDelete($id: ID!) { killChainPhaseEdit(id: $id) { delete } }`;
const MALWARE_ADD = gql`mutation malwareAdd($input: MalwareAddInput!) { malwareAdd(input: $input) { id } }`;
const MALWARE_DELETE = gql`mutation malwareDelete($id: ID!) { malwareEdit(id: $id) { delete } }`;

type Ref = { ref_id: string; entity_type: string; name: string; color: string | null };
type Row = { entity_id: string; values: { name: string; value: unknown; refs: Ref[] | null }[] };
const valuesOf = (rows: Row[], id: string) => Object.fromEntries((rows.find((row) => row.entity_id === id)?.values ?? []).map((v) => [v.name, v.refs ?? v.value]));

describe('DataTableView attributes of the rows', () => {
  let authorId: string;
  let phaseId: string;
  let malwareId: string;
  let amberMalwareId: string;

  beforeAll(async () => {
    // An author the green user cannot read, and a malware the green user cannot read.
    const author = await queryAsAdminWithSuccess({ query: ORGANIZATION_ADD, variables: { input: { name: 'dtv-attr-author', objectMarking: [MARKING_TLP_AMBER] } } });
    authorId = author.data?.organizationAdd.id;
    const phase = await queryAsAdminWithSuccess({ query: KILL_CHAIN_PHASE_ADD, variables: { input: { kill_chain_name: 'dtv-chain', phase_name: 'dtv-persistence', x_opencti_order: 1 } } });
    phaseId = phase.data?.killChainPhaseAdd.id;
    const malware = await queryAsAdminWithSuccess({
      query: MALWARE_ADD,
      variables: {
        input: {
          name: 'dtv-attr-malware',
          is_family: false,
          capabilities: ['exfiltrates-data', 'persists-after-system-reboot'],
          first_seen: '2026-01-15T00:00:00.000Z',
          createdBy: authorId,
          killChainPhases: [phaseId],
        },
      },
    });
    malwareId = malware.data?.malwareAdd.id;
    const amberMalware = await queryAsAdminWithSuccess({
      query: MALWARE_ADD,
      variables: { input: { name: 'dtv-attr-amber-malware', is_family: false, capabilities: ['exfiltrates-data'], objectMarking: [MARKING_TLP_AMBER] } },
    });
    amberMalwareId = amberMalware.data?.malwareAdd.id;
  });

  afterAll(async () => {
    for (const id of [malwareId, amberMalwareId].filter((i) => i)) {
      await queryAsAdminWithSuccess({ query: MALWARE_DELETE, variables: { id } });
    }
    if (phaseId) await queryAsAdminWithSuccess({ query: KILL_CHAIN_PHASE_DELETE, variables: { id: phaseId } });
    if (authorId) await queryAsAdminWithSuccess({ query: ORGANIZATION_DELETE, variables: { id: authorId } });
  });

  it('should give the attributes of an entity type a list can display', async () => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: ATTRIBUTES_QUERY, variables: { entityType: 'Malware' } });
    const attributes: string[] = result.data?.dataTableAttributes.map(({ name }: { name: string }) => name);
    expect(attributes).toEqual(expect.arrayContaining(['capabilities', 'first_seen', 'implementation_languages', 'killChainPhases', 'createdBy']));
    expect(attributes).not.toContain('authorized_members');
    expect(attributes).not.toContain('internal_id');
  });

  it('should say which attributes the lists can be sorted by', async () => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, { query: ATTRIBUTES_QUERY, variables: { entityType: 'Malware' } });
    const sortable = Object.fromEntries(result.data?.dataTableAttributes.map(({ name, sortable: isSortable }: { name: string; sortable: boolean }) => [name, isSortable]));
    expect(sortable.first_seen).toBe(true);
    expect(sortable.capabilities).toBe(true);
    // Sorted by a script of Elasticsearch, the search engine of the tests.
    expect(sortable.createdBy).toBe(true);
    expect(sortable.description).toBe(false);
    expect(sortable.objectLabel).toBe(false);
  });

  it('should sort a list by an attribute its query did not accept before', async () => {
    const sorted = async (orderBy: string, orderMode: string) => {
      const result = await queryAsAdminWithSuccess({ query: MALWARES_SORTED_QUERY, variables: { orderBy, orderMode, search: 'dtv-attr' } });
      return result.data?.malwares.edges.map(({ node }: { node: { name: string } }) => node.name);
    };
    // Only the first malware has a first seen date: the other one comes last, newest first.
    expect(await sorted('first_seen', 'desc')).toEqual(['dtv-attr-malware', 'dtv-attr-amber-malware']);
    expect(await sorted('first_seen', 'asc')).toEqual(['dtv-attr-amber-malware', 'dtv-attr-malware']);
    // Sorted by the name of the author (a script of the search engine): no author is an empty name.
    expect(await sorted('createdBy', 'desc')).toEqual(['dtv-attr-malware', 'dtv-attr-amber-malware']);
    expect(await sorted('createdBy', 'asc')).toEqual(['dtv-attr-amber-malware', 'dtv-attr-malware']);
    // Multiple values: sorted by the smallest one ascending, by the largest one descending.
    expect(await sorted('capabilities', 'asc')).toHaveLength(2);
  });

  it('should refuse an unknown entity type', async () => {
    await queryAsAdminWithError({ query: ATTRIBUTES_QUERY, variables: { entityType: 'Not-A-Type' } }, 'Unknown entity type', 'FUNCTIONAL_ERROR');
  });

  it('should refuse a user without the capability to access the knowledge', async () => {
    await queryAsUserIsExpectedForbidden(USER_PLATFORM_ADMIN, { query: ATTRIBUTES_QUERY, variables: { entityType: 'Malware' } });
    await queryAsUserIsExpectedForbidden(USER_PLATFORM_ADMIN, { query: VALUES_QUERY, variables: { ids: [malwareId], attributes: ['name'] } });
  });

  it('should give the values of the attributes asked, references by their names, and ignore the other attributes', async () => {
    const result = await queryAsAdminWithSuccess({
      query: VALUES_QUERY,
      variables: { ids: [malwareId], attributes: ['capabilities', 'first_seen', 'killChainPhases', 'createdBy', 'creator_id', 'report_types', 'authorized_members'] },
    });
    const values = valuesOf(result.data?.dataTableAttributeValues, malwareId);
    expect([...(values.capabilities as string[])].sort()).toEqual(['exfiltrates-data', 'persists-after-system-reboot']);
    expect(values.first_seen).toBe('2026-01-15T00:00:00.000Z');
    expect(values.killChainPhases).toEqual([{ ref_id: phaseId, entity_type: 'Kill-Chain-Phase', name: 'dtv-persistence', color: null }]);
    expect(values.createdBy).toEqual([{ ref_id: authorId, entity_type: 'Organization', name: 'dtv-attr-author', color: null }]);
    // The creators, as the API gives them.
    expect((values.creator_id as Ref[]).map((ref) => ref.entity_type)).toEqual(['User']);
    // Not an attribute of a malware, and an internal attribute: never given.
    expect(Object.keys(values)).not.toContain('report_types');
    expect(Object.keys(values)).not.toContain('authorized_members');
  });

  it('should only give the rows the user can read, and restrict the objects the user cannot read', async () => {
    const result = await queryAsUserWithSuccess(USER_PARTICIPATE, {
      query: VALUES_QUERY,
      variables: { ids: [malwareId, amberMalwareId], attributes: ['capabilities', 'createdBy'] },
    });
    const rows: Row[] = result.data?.dataTableAttributeValues;
    expect(rows.map((row) => row.entity_id)).toEqual([malwareId]);
    const values = valuesOf(rows, malwareId);
    expect([...(values.capabilities as string[])].sort()).toEqual(['exfiltrates-data', 'persists-after-system-reboot']);
    expect((values.createdBy as { name: string }[])[0].name).toBe('Restricted');
  });

  it('should refuse more rows than a page', async () => {
    const ids = Array.from({ length: MAX_ROWS + 1 }, (_, index) => `id-${index}`);
    await queryAsAdminWithError({ query: VALUES_QUERY, variables: { ids, attributes: ['capabilities'] } }, 'Too many rows');
  });
});
