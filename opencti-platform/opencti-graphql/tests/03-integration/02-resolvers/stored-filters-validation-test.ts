import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import * as entrepriseEdition from '../../../src/enterprise-edition/ee';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithError, queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { updateAttribute } from '../../../src/database/middleware';
import { ENTITY_TYPE_WORKSPACE } from '../../../src/modules/workspace/workspace-types';
import { PLAYBOOK_INTERNAL_DATA_CRON } from '../../../src/modules/playbook/playbook-components';
import { toB64 } from '../../../src/utils/base64';
import pjson from '../../../package.json';
import { createHasCoveredRelTask } from '../../../src/modules/securityCoverage/securityCoverageResult/securityCoverageResult-domain';
import { importDashboard, workspaceImportConfiguration, workspaceImportWidgetConfiguration } from '../../../src/modules/workspace/workspace-import';
import { addWorkspace } from '../../../src/modules/workspace/workspace-domain';
import { playbookDuplicate } from '../../../src/modules/playbook/playbook-domain';
import { ENTITY_TYPE_PLAYBOOK } from '../../../src/modules/playbook/playbook-types';
import { importConfigPresetPlaybook } from '../../../src/modules/playbook/playbook-import';
import { ConfigImportMode } from '../../../src/modules/configImport/configImport-types';
import type { AuthUser } from '../../../src/types/user';
import { createFeed, editFeed } from '../../../src/modules/dataSharing/feed-domain';
import { createTaxiiCollection, taxiiCollectionEditField } from '../../../src/modules/dataSharing/taxiiCollection-domain';
import { createStreamCollection, streamCollectionEditField } from '../../../src/modules/dataSharing/streamCollection-domain';
import { checkRetentionRule, createRetentionRule, retentionRuleEditField } from '../../../src/modules/retentionRules/retentionRules-domain';
import { getMassWorkflowTransitions } from '../../../src/modules/workflow/domain/workflow-domain';
import { duplicateWorkspace, workspaceEditField } from '../../../src/modules/workspace/workspace-domain';
import { addPublicDashboard } from '../../../src/modules/publicDashboard/publicDashboard-domain';
import { addSavedFilter, deleteSavedFilter } from '../../../src/modules/savedFilter/savedFilter-domain';
import { playbookAddNode, playbookEdit, playbookImport } from '../../../src/modules/playbook/playbook-domain';
import taskResolvers from '../../../src/resolvers/backgroundTask';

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
const userEmailFilters = filtersOn('user_email');
const RESTRICTED_MESSAGE = 'Restricted filter keys';
// the writer of a stored filter: no capability gives access to the user_email key
const WITHOUT_ACCESSES_USER: AuthUser = { ...ADMIN_USER, capabilities: [{ name: 'KNOWLEDGE_KNUPDATE_KNDELETE' }] };
const twoInputs = (good: string, bad: string, key = 'filters') => [{ key, value: [good] }, { key, value: [bad] }];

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
    it('rejects a non-filterable attribute in the last of several filters inputs', async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { name: 'stored filters stream two', filters: goodFilters } } });
      const id = created.data?.streamCollectionAdd.id;
      await queryAsAdminWithError({
        query: PATCH,
        variables: { id, input: [{ key: 'filters', value: [goodFilters] }, { key: 'filters', value: [badFilters] }] },
      }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
    it('checks the stix matching of every filters input, not only the first', async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { name: 'stored filters stream three', filters: goodFilters } } });
      const id = created.data?.streamCollectionAdd.id;
      // the key "name" is filterable through the API but cannot be matched on a stream
      await queryAsAdminWithError({
        query: PATCH,
        variables: { id, input: [{ key: 'filters', value: [goodFilters] }, { key: 'filters', value: [filtersOn('name')] }] },
      }, 'Stix filtering is not compatible with the provided filter key');
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
  });

  describe('workflow mass transitions', () => {
    const QUERY = gql`
      query WorkflowMassTransitions($entityType: String!, $filters: String) {
        workflowMassTransitions(entityType: $entityType, filters: $filters) { event }
      }
    `;
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: QUERY, variables: { entityType: 'Report', filters: badFilters } }, NOT_FILTERABLE_MESSAGE);
    });
    it('accepts filterable attributes in stored filters', async () => {
      const result = await queryAsAdmin({ query: QUERY, variables: { entityType: 'Report', filters: goodFilters } });
      expect(result.errors).toBeUndefined();
    });
  });

  describe('security coverage selection', () => {
    it('rejects a non-filterable attribute in stored filters', async () => {
      await expect(createHasCoveredRelTask(testContext, ADMIN_USER, 'unknown-id', { filters: badFilters })).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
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
    const EDIT = gql`
      mutation FeedEdit($id: ID!, $input: FeedAddInput!) {
        feedEdit(id: $id, input: $input) { id filters }
      }
    `;
    const DELETE = gql`
      mutation FeedDelete($id: ID!) {
        feedDelete(id: $id)
      }
    `;
    it('rejects a non-filterable attribute in stored filters', async () => {
      await queryAsAdminWithError({ query: ADD, variables: { input: { ...baseInput, filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
    });
    it('rejects a non-filterable attribute when editing stored filters', async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { ...baseInput, filters: goodFilters } } });
      const id = created.data?.feedAdd.id;
      await queryAsAdminWithError({ query: EDIT, variables: { id, input: { ...baseInput, filters: badFilters } } }, NOT_FILTERABLE_MESSAGE);
      const edited = await queryAsAdminWithSuccess({ query: EDIT, variables: { id, input: { ...baseInput, filters: filtersOn('entity_type', ['Malware']) } } });
      expect(edited.data?.feedEdit.filters).toBe(filtersOn('entity_type', ['Malware']));
      await queryAsAdmin({ query: DELETE, variables: { id } });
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
    it('rejects a non-filterable attribute in the manifest of a created workspace', async () => {
      const input = { type: 'dashboard', name: 'stored filters new', manifest: manifestWith(badFilters) };
      await expect(addWorkspace(testContext, ADMIN_USER, input as any)).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
    });
    it('accepts filterable attributes in the manifest of a created workspace', async () => {
      const input = { type: 'dashboard', name: 'stored filters new', manifest: manifestWith(goodFilters) };
      const created = await addWorkspace(testContext, ADMIN_USER, input as any);
      await queryAsAdmin({ query: DELETE, variables: { id: created.id } });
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

  describe('dashboard imports', () => {
    const jsonUpload = (content: object, name: string) => createUploadFromBuffer(Buffer.from(JSON.stringify(content)), name, 'application/json');
    const widgetOf = (filters: string) => ({
      id: 'widget-1',
      type: 'number',
      perspective: 'entities',
      dataSelection: [{ label: 'reports', date_attribute: 'created_at', perspective: 'entities', filters: JSON.parse(filters) }],
      parameters: { title: 'reports' },
      layout: { w: 4, h: 2, x: 0, y: 0, i: 'widget-1', moved: false, static: false },
    });
    const manifestOf = (filters: string) => toB64({ widgets: { 'widget-1': widgetOf(filters) }, config: {} }) as string;
    const IMPORT_FILE = gql`
      mutation WorkspaceImport($file: Upload!) {
        workspaceConfigurationImport(file: $file)
      }
    `;
    const IMPORT_WIDGET = gql`
      mutation WorkspaceImportWidget($id: ID!, $input: ImportConfigurationInput!) {
        workspaceWidgetConfigurationImport(id: $id, input: $input) { id }
      }
    `;
    const ADD = gql`
      mutation WorkspaceAdd($input: WorkspaceAddInput!) {
        workspaceAdd(input: $input) { id }
      }
    `;
    const DELETE = gql`
      mutation WorkspaceDelete($id: ID!) {
        workspaceDelete(id: $id)
      }
    `;
    it('rejects a non-filterable attribute in a dashboard file', async () => {
      const file = jsonUpload({ openCTI_version: pjson.version, type: 'dashboard', configuration: { name: 'stored filters import', manifest: manifestOf(badFilters) } }, 'dashboard.json');
      await queryAsAdminWithError({ query: IMPORT_FILE, variables: { file } }, NOT_FILTERABLE_MESSAGE);
    });
    it('rejects a non-filterable attribute in a widget file', async () => {
      const created = await queryAsAdminWithSuccess({ query: ADD, variables: { input: { type: 'dashboard', name: 'stored filters widget import' } } });
      const id = created.data?.workspaceAdd.id;
      const file = jsonUpload({ openCTI_version: pjson.version, type: 'widget', configuration: toB64(widgetOf(badFilters)) }, 'widget.json');
      await queryAsAdminWithError({
        query: IMPORT_WIDGET,
        variables: { id, input: { importType: 'widget', file, dashboardManifest: toB64({ widgets: {}, config: {} }) } },
      }, NOT_FILTERABLE_MESSAGE);
      await queryAsAdmin({ query: DELETE, variables: { id } });
    });
    it('refuses a non-filterable attribute in a dashboard configuration import', async () => {
      const result = await importDashboard(testContext, ADMIN_USER, { name: 'stored filters preset', manifest: manifestOf(badFilters) }, { mode: ConfigImportMode.Overwrite });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(JSON.stringify(result)).toContain(NOT_FILTERABLE_MESSAGE);
    });
    it('checks the capabilities of the importing user on a dashboard file', async () => {
      const upload = jsonUpload({ openCTI_version: pjson.version, type: 'dashboard', configuration: { name: 'user email import', manifest: manifestOf(userEmailFilters) } }, 'dashboard.json');
      await expect(async () => workspaceImportConfiguration(testContext, WITHOUT_ACCESSES_USER, upload.promise as any)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
    it('checks the capabilities of the importing user on a widget file', async () => {
      const upload = jsonUpload({ openCTI_version: pjson.version, type: 'widget', configuration: toB64(widgetOf(userEmailFilters)) }, 'widget.json');
      const input = { importType: 'widget', file: upload.promise, dashboardManifest: toB64({ widgets: {}, config: {} }) };
      await expect(async () => workspaceImportWidgetConfiguration(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', input as any)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
    it('checks the capabilities of the importing user on a dashboard configuration import', async () => {
      const result = await importDashboard(testContext, WITHOUT_ACCESSES_USER, { name: 'user email preset', manifest: manifestOf(userEmailFilters) }, { mode: ConfigImportMode.Overwrite });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(JSON.stringify(result)).toContain(RESTRICTED_MESSAGE);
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
    const definitionWith = (filters: string) => JSON.stringify({
      nodes: [{ id: 'entry', name: 'entry', position: { x: 0, y: 0 }, component_id: PLAYBOOK_INTERNAL_DATA_CRON.id, configuration: JSON.stringify({ filters }) }],
      links: [],
    });
    it('rejects a non-filterable attribute in the last of several definition inputs', async () => {
      const PATCH = gql`
        mutation PlaybookFieldPatch($id: ID!, $input: [EditInput!]!) {
          playbookFieldPatch(id: $id, input: $input) { id }
        }
      `;
      await queryAsAdminWithError({
        query: PATCH,
        variables: { id: playbookId, input: [{ key: 'playbook_definition', value: [definitionWith(goodFilters)] }, { key: 'playbook_definition', value: [definitionWith(badFilters)] }] },
      }, NOT_FILTERABLE_MESSAGE);
    });
    it('rejects a non-filterable attribute in a playbook file', async () => {
      const IMPORT = gql`
        mutation PlaybookImport($file: Upload!) {
          playbookImport(file: $file)
        }
      `;
      const content = { openCTI_version: pjson.version, type: 'playbook', configuration: { name: 'stored filters playbook import', description: '', playbook_definition: definitionWith(badFilters) } };
      const file = createUploadFromBuffer(Buffer.from(JSON.stringify(content)), 'playbook.json', 'application/json');
      await queryAsAdminWithError({ query: IMPORT, variables: { file } }, NOT_FILTERABLE_MESSAGE);
    });
    it('refuses a non-filterable attribute in a playbook configuration import', async () => {
      const result = await importConfigPresetPlaybook(testContext, ADMIN_USER, { name: 'stored filters playbook preset', playbook_definition: definitionWith(badFilters) }, { mode: ConfigImportMode.Overwrite });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(JSON.stringify(result)).toContain(NOT_FILTERABLE_MESSAGE);
    });
    it('rejects a non-filterable attribute in the definition of a duplicated playbook', async () => {
      // a definition stored before the check exists
      await updateAttribute(testContext, ADMIN_USER, playbookId, ENTITY_TYPE_PLAYBOOK, [{ key: 'playbook_definition', value: [definitionWith(badFilters)] }]);
      await expect(playbookDuplicate(testContext, ADMIN_USER, playbookId)).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
    });
    it('checks the capabilities of the writing user when editing a definition', async () => {
      const input = [{ key: 'playbook_definition', value: [definitionWith(userEmailFilters)] }];
      await expect(async () => playbookEdit(testContext, WITHOUT_ACCESSES_USER, playbookId, input)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
    it('checks the run as of every definition input, not only the first', async () => {
      const withRunAs = JSON.stringify({
        nodes: [{ id: 'entry', name: 'entry', position: { x: 0, y: 0 }, component_id: PLAYBOOK_INTERNAL_DATA_CRON.id, configuration: JSON.stringify({ run_as: 'not-a-user-id' }) }],
        links: [],
      });
      const input = [{ key: 'playbook_definition', value: [definitionWith(goodFilters)] }, { key: 'playbook_definition', value: [withRunAs] }];
      await expect(async () => playbookEdit(testContext, ADMIN_USER, playbookId, input)).rejects.toThrow('The "run as" user must be yourself or a service account');
    });
    it('checks the capabilities of the writing user when adding a node', async () => {
      await expect(async () => playbookAddNode(testContext, WITHOUT_ACCESSES_USER, playbookId, nodeWith(userEmailFilters) as any)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
    it('checks the capabilities of the importing user on a playbook file', async () => {
      const content = { openCTI_version: pjson.version, type: 'playbook', configuration: { name: 'user email playbook import', description: '', playbook_definition: definitionWith(userEmailFilters) } };
      const upload = createUploadFromBuffer(Buffer.from(JSON.stringify(content)), 'playbook.json', 'application/json');
      await expect(async () => playbookImport(testContext, WITHOUT_ACCESSES_USER, upload.promise as any)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
    it('checks the capabilities of the importing user on a playbook configuration import', async () => {
      const result = await importConfigPresetPlaybook(testContext, WITHOUT_ACCESSES_USER, { name: 'user email playbook preset', playbook_definition: definitionWith(userEmailFilters) }, { mode: ConfigImportMode.Overwrite });
      expect(result).toMatchObject({ status: 'failed', code: 'invalid' });
      expect(JSON.stringify(result)).toContain(RESTRICTED_MESSAGE);
    });
    it('checks the capabilities of the writing user when duplicating a playbook', async () => {
      await updateAttribute(testContext, ADMIN_USER, playbookId, ENTITY_TYPE_PLAYBOOK, [{ key: 'playbook_definition', value: [definitionWith(userEmailFilters)] }]);
      await expect(async () => playbookDuplicate(testContext, WITHOUT_ACCESSES_USER, playbookId)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
  });

  describe('writers without the capability on user_email', () => {
    const manifestOf = (filters: string) => toB64({
      widgets: { w1: { id: 'w1', type: 'number', dataSelection: [{ label: 'x', date_attribute: 'created_at', perspective: 'entities', filters: JSON.parse(filters) }], parameters: {}, layout: {} } },
      config: {},
    }) as string;
    const feedInput = {
      name: 'user email feed',
      separator: ',',
      feed_date_attribute: 'created_at',
      rolling_time: 60,
      include_header: true,
      feed_types: ['Report'],
      feed_attributes: [{ attribute: 'value', mappings: [{ type: 'Report', attribute: 'name' }] }],
      filters: userEmailFilters,
    };
    const retentionInput = { name: 'user email retention', max_retention: 30, retention_unit: 'days', scope: 'knowledge', filters: userEmailFilters };
    const editFilters = [{ key: 'filters', value: [userEmailFilters] }];
    // each write path checks the filters with the user who writes them
    const WRITE_PATHS: [string, () => Promise<unknown> | unknown][] = [
      ['feed creation', () => createFeed(testContext, WITHOUT_ACCESSES_USER, feedInput as any)],
      ['feed edition', () => editFeed(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', feedInput as any)],
      ['taxii collection creation', () => createTaxiiCollection(testContext, WITHOUT_ACCESSES_USER, { name: 'user email taxii', filters: userEmailFilters } as any)],
      ['taxii collection edition', () => taxiiCollectionEditField(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', editFilters)],
      ['stream collection creation', () => createStreamCollection(testContext, WITHOUT_ACCESSES_USER, { name: 'user email stream', filters: userEmailFilters } as any)],
      ['stream collection edition', () => streamCollectionEditField(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', editFilters)],
      ['retention rule check', () => checkRetentionRule(testContext, WITHOUT_ACCESSES_USER, retentionInput as any)],
      ['retention rule creation', () => createRetentionRule(testContext, WITHOUT_ACCESSES_USER, retentionInput as any)],
      ['retention rule edition', () => retentionRuleEditField(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', editFilters)],
      ['workflow mass transitions', () => getMassWorkflowTransitions(testContext, WITHOUT_ACCESSES_USER, 'Report', { filters: userEmailFilters })],
      ['query task creation', () => taskResolvers.Mutation.queryTaskAdd(null, { input: { scope: 'KNOWLEDGE', filters: userEmailFilters, actions: [] } }, { ...testContext, user: WITHOUT_ACCESSES_USER })],
      ['security coverage task', () => createHasCoveredRelTask(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', { filters: userEmailFilters })],
      ['dashboard creation', () => addWorkspace(testContext, { ...WITHOUT_ACCESSES_USER, capabilities: [{ name: 'EXPLORE_EXUPDATE' }] }, { type: 'dashboard', name: 'user email dashboard', manifest: manifestOf(userEmailFilters) } as any)],
      ['dashboard edition', () => workspaceEditField(testContext, WITHOUT_ACCESSES_USER, 'unknown-id', [{ key: 'manifest', value: [manifestOf(userEmailFilters)] }])],
      ['dashboard duplication', () => duplicateWorkspace(testContext, WITHOUT_ACCESSES_USER, { type: 'dashboard', name: 'user email copy', manifest: manifestOf(userEmailFilters) } as any)],
    ];
    it.each(WRITE_PATHS)('refuses user_email on %s', async (_label, write) => {
      await expect(async () => write()).rejects.toThrow(RESTRICTED_MESSAGE);
    });
  });

  describe('patches with several inputs', () => {
    // the last input for a key is the one stored: each of them must be checked
    it('checks every filters input of a taxii collection patch', async () => {
      await expect(async () => taxiiCollectionEditField(testContext, ADMIN_USER, 'unknown-id', twoInputs(goodFilters, badFilters))).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
    });
    it('checks every filters input of a retention rule patch', async () => {
      await expect(async () => retentionRuleEditField(testContext, ADMIN_USER, 'unknown-id', twoInputs(goodFilters, badFilters))).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
    });
    it('checks every manifest input of a dashboard patch', async () => {
      const manifestOf = (filters: string) => toB64({
        widgets: { w1: { id: 'w1', type: 'number', dataSelection: [{ label: 'x', date_attribute: 'created_at', perspective: 'entities', filters: JSON.parse(filters) }], parameters: {}, layout: {} } },
        config: {},
      }) as string;
      const inputs = twoInputs(manifestOf(goodFilters), manifestOf(badFilters), 'manifest');
      await expect(async () => workspaceEditField(testContext, ADMIN_USER, 'unknown-id', inputs)).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
    });
  });

  describe('publication of a dashboard using saved filters', () => {
    const PUBLISH_INPUT = { name: 'saved filter publication', uri_key: 'saved-filter-publication', enabled: true };
    const manifestWithSavedFilter = (savedFilterId: string) => toB64({
      widgets: { w1: { id: 'w1', type: 'number', dataSelection: [{ label: 'x', date_attribute: 'created_at', perspective: 'entities', filters_id: savedFilterId }], parameters: {}, layout: {} } },
      config: {},
    }) as string;
    let dashboardId: string;
    const savedFilterIds: string[] = [];
    // a saved filter is not checked when it is written: it is resolved in the manifest when the dashboard is published
    const publishWithSavedFilter = async (filters: string, publisher: AuthUser) => {
      const savedFilter = await addSavedFilter(testContext, ADMIN_USER, { name: 'saved filter publication', scope: 'dashboard', filters });
      savedFilterIds.push(savedFilter.id);
      await updateAttribute(testContext, ADMIN_USER, dashboardId, ENTITY_TYPE_WORKSPACE, [{ key: 'manifest', value: [manifestWithSavedFilter(savedFilter.id)] }]);
      return addPublicDashboard(testContext, publisher, { ...PUBLISH_INPUT, dashboard_id: dashboardId } as any);
    };
    beforeAll(async () => {
      const created = await addWorkspace(testContext, ADMIN_USER, { type: 'dashboard', name: 'saved filter publication dashboard' } as any);
      dashboardId = created.id;
    });
    afterAll(async () => {
      await Promise.all(savedFilterIds.map((id) => deleteSavedFilter(testContext, ADMIN_USER, id)));
      await queryAsAdmin({ query: gql`mutation WorkspaceDelete($id: ID!) { workspaceDelete(id: $id) }`, variables: { id: dashboardId } });
    });
    it('rejects a non-filterable attribute in a saved filter of a widget', async () => {
      await expect(async () => publishWithSavedFilter(badFilters, ADMIN_USER)).rejects.toThrow(NOT_FILTERABLE_MESSAGE);
    });
    it('rejects user_email in a saved filter for a publisher without the capability', async () => {
      await expect(async () => publishWithSavedFilter(userEmailFilters, WITHOUT_ACCESSES_USER)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
    it('rejects user_email in the manifest for a publisher without the capability', async () => {
      const manifest = toB64({
        widgets: { w1: { id: 'w1', type: 'number', dataSelection: [{ label: 'x', date_attribute: 'created_at', perspective: 'entities', filters: JSON.parse(userEmailFilters) }], parameters: {}, layout: {} } },
        config: {},
      });
      await updateAttribute(testContext, ADMIN_USER, dashboardId, ENTITY_TYPE_WORKSPACE, [{ key: 'manifest', value: [manifest] }]);
      await expect(async () => addPublicDashboard(testContext, WITHOUT_ACCESSES_USER, { ...PUBLISH_INPUT, dashboard_id: dashboardId } as any)).rejects.toThrow(RESTRICTED_MESSAGE);
    });
  });
});
