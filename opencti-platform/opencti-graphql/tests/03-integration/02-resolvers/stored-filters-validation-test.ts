import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import { queryAsAdmin, queryAsAdminWithError, queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { updateAttribute } from '../../../src/database/middleware';
import { ENTITY_TYPE_WORKSPACE } from '../../../src/modules/workspace/workspace-types';
import { PLAYBOOK_INTERNAL_DATA_CRON } from '../../../src/modules/playbook/playbook-components';
import { toB64 } from '../../../src/utils/base64';

// Stored filters (retention rules, feeds, collections, background tasks...) are executed later by the server.
// They must go through the same filter key validation as the filters given directly to the API (#20945).

const NOT_FILTERABLE_MESSAGE = 'Incorrect filter keys not filterable';

const filtersOn = (key: string, values: string[] = ['test']) => JSON.stringify({
  mode: 'and',
  filters: [{ key: [key], operator: 'eq', values, mode: 'or' }],
  filterGroups: [],
});
const badFilters = filtersOn('x_opencti_graph_data');
const nestedBadFilters = JSON.stringify({
  mode: 'and',
  filters: [],
  filterGroups: [JSON.parse(badFilters)],
});
const goodFilters = filtersOn('entity_type', ['Report']);

describe('Stored filters validation', () => {
  describe('retention rules', () => {
    const ADD = gql`
      mutation RetentionRuleAdd($input: RetentionRuleAddInput!) {
        retentionRuleAdd(input: $input) { id }
      }
    `;
    const PATCH = gql`
      mutation RetentionRuleFieldPatch($id: ID!, $input: [EditInput]!) {
        retentionRuleEdit(id: $id) { fieldPatch(input: $input) { id filters } }
      }
    `;
    const CHECK = gql`
      mutation RetentionRuleCheck($input: RetentionRuleAddInput) {
        retentionRuleCheck(input: $input)
      }
    `;
    const DELETE = gql`
      mutation RetentionRuleDelete($id: ID!) {
        retentionRuleEdit(id: $id) { delete }
      }
    `;
    const baseInput = { name: 'stored filters validation', max_retention: 30, retention_unit: 'days', scope: 'knowledge' };
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD, variables: { input: { ...baseInput, filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdminWithError({ query: ADD, variables: { input: { ...baseInput, filters: nestedBadFilters } } }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdminWithError({ query: CHECK, variables: { input: { ...baseInput, filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
    });
    it('rejects a non-filterable attribute when editing stored filters', async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { ...baseInput, filters: goodFilters } } });
      const id = created.data?.retentionRuleAdd.id;
      await queryAsAdminWithError({ query: PATCH, variables: { id, input: [{ key: 'filters', value: [badFilters] }] } }, NOT_FILTERABLE_MESSAGE);
      const patched = await queryAsAdminWithSuccess({ query: PATCH, variables: { id, input: [{ key: 'filters', value: [filtersOn('entity_type', ['Malware'])] }] } });
      expect(patched.data?.retentionRuleEdit.fieldPatch.filters).toBe(filtersOn('entity_type', ['Malware']));
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
    it('accepts filterable attributes in stored filters', async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { ...baseInput, filters: goodFilters } } });
      const id = created.data?.retentionRuleAdd.id;
      expect(id).toBeDefined();
      const checked = await queryAsAdmin({ query: CHECK, variables: { input: { ...baseInput, filters: goodFilters } } });
      expect(checked.errors).toBeUndefined();
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
  });

  describe('taxii collections', () => {
    const ADD = gql`
      mutation TaxiiCollectionAdd($input: TaxiiCollectionAddInput!) {
        taxiiCollectionAdd(input: $input) { id }
      }
    `;
    const PATCH = gql`
      mutation TaxiiCollectionFieldPatch($id: ID!, $input: [EditInput]!) {
        taxiiCollectionEdit(id: $id) { fieldPatch(input: $input) { id } }
      }
    `;
    const DELETE = gql`
      mutation TaxiiCollectionDelete($id: ID!) {
        taxiiCollectionEdit(id: $id) { delete }
      }
    `;
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD, variables: { input: { name: 'stored filters taxii', filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { name: 'stored filters taxii', filters: goodFilters } } });
      const id = created.data?.taxiiCollectionAdd.id;
      expect(id).toBeDefined();
      await queryAsAdminWithError({ query: PATCH, variables: { id, input: [{ key: 'filters', value: [badFilters] }] } }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
  });

  describe('stream collections', () => {
    const ADD = gql`
      mutation StreamCollectionAdd($input: StreamCollectionAddInput!) {
        streamCollectionAdd(input: $input) { id }
      }
    `;
    const PATCH = gql`
      mutation StreamCollectionFieldPatch($id: ID!, $input: [EditInput]!) {
        streamCollectionEdit(id: $id) { fieldPatch(input: $input) { id } }
      }
    `;
    const DELETE = gql`
      mutation StreamCollectionDelete($id: ID!) {
        streamCollectionEdit(id: $id) { delete }
      }
    `;
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD, variables: { input: { name: 'stored filters stream', filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { name: 'stored filters stream', filters: goodFilters } } });
      const id = created.data?.streamCollectionAdd.id;
      expect(id).toBeDefined();
      await queryAsAdminWithError({ query: PATCH, variables: { id, input: [{ key: 'filters', value: [badFilters] }] } }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
  });

  describe('feeds', () => {
    const ADD = gql`
      mutation FeedAdd($input: FeedAddInput!) {
        feedAdd(input: $input) { id }
      }
    `;
    const baseInput = {
      name: 'stored filters feed',
      separator: ',',
      feed_date_attribute: 'created_at',
      rolling_time: 60,
      include_header: true,
      feed_types: ['Report'],
      feed_attributes: [{ attribute: 'value', mappings: [{ type: 'Report', attribute: 'name' }] }],
    };
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD, variables: { input: { ...baseInput, filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
    });
  });

  describe('background tasks', () => {
    const ADD = gql`
      mutation QueryTaskAdd($input: QueryTaskAddInput!) {
        queryTaskAdd(input: $input) { id }
      }
    `;
    const input = { scope: 'KNOWLEDGE', actions: [{ type: 'ADD', context: { values: [] } }] };
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD, variables: { input: { ...input, filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
    });
  });

  describe('dashboards', () => {
    const manifestWith = (filters: string) => toB64({
      widgets: {
        'widget-1': {
          id: 'widget-1',
          type: 'number',
          perspective: 'entities',
          dataSelection: [{ label: 'reports', date_attribute: 'created_at', perspective: 'entities', filters: JSON.parse(filters) }],
          parameters: { title: 'reports' },
          layout: { w: 4, h: 2, x: 0, y: 0, i: 'widget-1', moved: false, static: false },
        },
      },
      config: {},
    });
    const ADD = gql`
      mutation WorkspaceAdd($input: WorkspaceAddInput!) {
        workspaceAdd(input: $input) { id }
      }
    `;
    const PATCH = gql`
      mutation WorkspaceFieldPatch($id: ID!, $input: [EditInput!]!) {
        workspaceFieldPatch(id: $id, input: $input) { id }
      }
    `;
    const DUPLICATE = gql`
      mutation WorkspaceDuplicate($input: WorkspaceDuplicateInput!) {
        workspaceDuplicate(input: $input) { id }
      }
    `;
    const DELETE = gql`
      mutation WorkspaceDelete($id: ID!) {
        workspaceDelete(id: $id)
      }
    `;
    const PUBLISH = gql`
      mutation PublicDashboardAdd($input: PublicDashboardAddInput!) {
        publicDashboardAdd(input: $input) { id }
      }
    `;
    let dashboardId: string;
    beforeAll(async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { type: 'dashboard', name: 'stored filters dashboard' } } });
      dashboardId = created.data?.workspaceAdd.id;
    });
    afterAll(async () => {
      await queryAsAdmin({ query: DELETE, variables: { id: dashboardId } });
    });
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: PATCH, variables: { id: dashboardId, input: [{ key: 'manifest', value: [manifestWith(badFilters)] }] } }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdminWithError({ query: DUPLICATE, variables: { input: { type: 'dashboard', name: 'stored filters copy', manifest: manifestWith(badFilters) } } }, NOT_FILTERABLE_MESSAGE);
    });
    it('accepts filterable attributes in stored filters', async () => {
      const patched = await queryAsAdmin({ query: PATCH, variables: { id: dashboardId, input: [{ key: 'manifest', value: [manifestWith(goodFilters)] }] } });
      expect(patched.errors).toBeUndefined();
      const duplicated = await queryAsAdminWithSuccess({ query: DUPLICATE, variables: { input: { type: 'dashboard', name: 'stored filters copy', manifest: manifestWith(goodFilters) } } });
      await queryAsAdmin({ query: DELETE, variables: { id: duplicated.data?.workspaceDuplicate.id } });
    });
    it('rejects a non-filterable attribute in the manifest of a published dashboard', async () => {
      // a manifest stored before the check exists
      await updateAttribute(testContext, ADMIN_USER, dashboardId, ENTITY_TYPE_WORKSPACE, [{ key: 'manifest', value: [manifestWith(badFilters)] }]);
      await queryAsAdminWithError({
        query: PUBLISH,
        variables: { input: { name: 'stored filters public', uri_key: 'stored-filters-public', dashboard_id: dashboardId, enabled: true } },
      }, NOT_FILTERABLE_MESSAGE);
    });
  });

  describe('playbooks', () => {
    const ADD = gql`
      mutation PlaybookAdd($input: PlaybookAddInput!) {
        playbookAdd(input: $input) { id }
      }
    `;
    const ADD_NODE = gql`
      mutation PlaybookAddNode($id: ID!, $input: PlaybookAddNodeInput!) {
        playbookAddNode(id: $id, input: $input)
      }
    `;
    const DELETE = gql`
      mutation PlaybookDelete($id: ID!) {
        playbookDelete(id: $id)
      }
    `;
    const nodeWith = (filters: string) => ({
      component_id: PLAYBOOK_INTERNAL_DATA_CRON.id,
      configuration: JSON.stringify({ filters }),
      name: 'entry',
      position: { x: 1, y: 1 },
    });
    let playbookId: string;
    beforeAll(async () => {
      vi.spyOn(entrepriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
      vi.spyOn(entrepriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { name: 'stored filters playbook' } } });
      playbookId = created.data?.playbookAdd.id;
    });
    afterAll(async () => {
      await queryAsAdmin({ query: DELETE, variables: { id: playbookId } });
      vi.restoreAllMocks();
    });
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD_NODE, variables: { id: playbookId, input: nodeWith(badFilters) } }, NOT_FILTERABLE_MESSAGE);
    });
    it('accepts filterable attributes in stored filters', async () => {
      const added = await queryAsAdmin({ query: ADD_NODE, variables: { id: playbookId, input: nodeWith(goodFilters) } });
      expect(added.errors).toBeUndefined();
    });
  });
});
