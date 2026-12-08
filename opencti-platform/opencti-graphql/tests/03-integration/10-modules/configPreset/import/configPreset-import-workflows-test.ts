import { afterAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { buildZip, itemFile, metadataFile } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithSuccess } from '../../../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { getClientBase } from '../../../../../src/database/redis';
import { findAllStatusTemplates, statusTemplateDelete } from '../../../../../src/domain/status';
import { deleteWorkflowDefinition, getWorkflowDefinition } from '../../../../../src/modules/workflow/domain/workflow-domain';
import { getStatusTemplateStandardId } from '../../../../../src/modules/statusTemplate/statusTemplate-import';

const UPLOAD_MUTATION = gql`mutation ConfigPresetWorkflowsUpload($file: Upload!) { configPresetImportUpload(file: $file) { id } }`;
const IMPORT_MUTATION = gql`
  mutation ConfigPresetWorkflowsImport($file_id: ID!, $selections: [ConfigPresetSelectionInput!]!, $dry_run: Boolean) {
    configPresetImport(file_id: $file_id, selections: $selections, dry_run: $dry_run) { results { type key status reason } }
  }
`;
const PARTIAL_PREVIEW_MUTATION = gql`
  mutation ConfigPresetPartialWorkflowsPreview($file: Upload!, $type: ID!, $scope: String) {
    configPresetPartialImportPreview(file: $file, type: $type, scope: $scope) {
      default_mode
      type { key label modes items { key label exists } }
    }
  }
`;
const PARTIAL_IMPORT_MUTATION = gql`
  mutation ConfigPresetPartialWorkflowsImport($file: Upload!, $type: ID!, $items: [ID!]!, $scope: String) {
    configPresetPartialImport(file: $file, type: $type, items: $items, scope: $scope) {
      results { type key status reason }
      counts { created overwritten skipped failed }
    }
  }
`;

const PREFIX = 'Config preset workflow';
const WIZARD_TYPE = 'Note';
const PARTIAL_TYPE = 'Opinion';
// A status template referenced by a workflow cannot be deleted: each run has its own
const RUN = Date.now();
const OPEN = `${PREFIX} open ${RUN}`;
const CLOSED = `${PREFIX} closed ${RUN}`;
const UNKNOWN = `${PREFIX} unknown ${RUN}`;

const workflowConfiguration = (targetType: string, closed = CLOSED) => ({
  target_type: targetType,
  scope: 'GLOBAL',
  name: `${PREFIX} ${targetType}`,
  definition: {
    initialState: getStatusTemplateStandardId(OPEN),
    states: [{ statusId: getStatusTemplateStandardId(OPEN) }, { statusId: getStatusTemplateStandardId(closed) }],
    transitions: [{ from: getStatusTemplateStandardId(OPEN), to: getStatusTemplateStandardId(closed), event: 'close' }],
  },
  references: { [getStatusTemplateStandardId(closed)]: closed },
});
const templateFile = (name: string) => [
  `taxonomy/status_templates/${getStatusTemplateStandardId(name)}.json`,
  itemFile('taxonomy.statusTemplates', getStatusTemplateStandardId(name), { name, color: '#00ff00' }),
] as const;
const workflowFile = (targetType: string, closed = CLOSED) => [
  `customization/workflows/${targetType}.json`,
  itemFile('customization.workflows', targetType, workflowConfiguration(targetType, closed)),
] as const;

const uploadZip = async (files: Record<string, string>) => {
  const result = await queryAsAdminWithSuccess({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(await buildZip(files), 'bundle.zip') } });
  return result.data?.configPresetImportUpload.id as string;
};
const importData = async (fileId: string, dryRun = false) => {
  const selections = [{ type: 'statusTemplates' }, { type: 'workflows' }];
  const { data, errors } = await queryAsAdmin({ query: IMPORT_MUTATION, variables: { file_id: fileId, selections, dry_run: dryRun } });
  expect(errors).toBeUndefined();
  return data?.configPresetImport.results as { type: string; key: string; status: string; reason: string | null }[];
};
const partialFiles = () => Object.fromEntries([['metadata.json', metadataFile()], workflowFile(PARTIAL_TYPE, UNKNOWN), workflowFile(WIZARD_TYPE)]);
const partialUpload = async () => createUploadFromBuffer(await buildZip(partialFiles()), 'bundle.zip');

describe('Config preset import: workflows', () => {
  afterAll(async () => {
    await queryAsAdmin({ query: gql`mutation ConfigPresetWorkflowsClear { configPresetImportSessionClear(delete_file: true) }` });
    await getClientBase().del(`config_preset_import_session_${ADMIN_USER.id}`);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, WIZARD_TYPE);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, PARTIAL_TYPE);
    const templates = await findAllStatusTemplates(testContext, ADMIN_USER, {});
    for (const template of templates.filter(({ name }) => name.startsWith(PREFIX))) {
      await statusTemplateDelete(testContext, ADMIN_USER, template.id).catch(() => undefined);
    }
  });

  it('imports the status templates first, then publishes the workflow that goes through them', async () => {
    const fileId = await uploadZip(Object.fromEntries([['metadata.json', metadataFile()], templateFile(OPEN), templateFile(CLOSED), workflowFile(WIZARD_TYPE)]));
    const dryRun = await importData(fileId, true);
    expect(dryRun.find(({ type }) => type === 'workflows')).toMatchObject({ key: WIZARD_TYPE, status: 'CREATED' });
    expect(await getWorkflowDefinition(testContext, ADMIN_USER, WIZARD_TYPE)).toBeNull();
    const results = await importData(fileId);
    expect(results.filter(({ type }) => type === 'statusTemplates').map(({ status }) => status)).toEqual(['CREATED', 'CREATED']);
    expect(results.find(({ type }) => type === 'workflows')).toMatchObject({ key: WIZARD_TYPE, status: 'CREATED' });
    expect(await getWorkflowDefinition(testContext, ADMIN_USER, WIZARD_TYPE)).toMatchObject({ name: `${PREFIX} ${WIZARD_TYPE}`, published: true });
  });

  it('previews only the workflow of the entity type of the screen', async () => {
    const { data, errors } = await queryAsAdmin({ query: PARTIAL_PREVIEW_MUTATION, variables: { file: await partialUpload(), type: 'workflows', scope: PARTIAL_TYPE } });
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImportPreview).toMatchObject({
      default_mode: 'OVERWRITE',
      type: { key: 'workflows', label: 'Workflows', modes: ['OVERWRITE'], items: [{ key: PARTIAL_TYPE, label: PARTIAL_TYPE, exists: false }] },
    });
  });

  it('fails the workflow of the entity type when a status template is missing, and names it', async () => {
    const { data, errors } = await queryAsAdmin({ query: PARTIAL_IMPORT_MUTATION, variables: { file: await partialUpload(), type: 'workflows', items: [PARTIAL_TYPE], scope: PARTIAL_TYPE } });
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImport.counts).toEqual({ created: 0, overwritten: 0, skipped: 0, failed: 1 });
    expect(data?.configPresetPartialImport.results[0]).toMatchObject({ key: PARTIAL_TYPE, status: 'FAILED', reason: `Missing references: ${UNKNOWN}` });
    expect(await getWorkflowDefinition(testContext, ADMIN_USER, PARTIAL_TYPE)).toBeNull();
  });

  it('skips the workflow of the entity type that is already published as it is', async () => {
    const { data, errors } = await queryAsAdmin({ query: PARTIAL_IMPORT_MUTATION, variables: { file: await partialUpload(), type: 'workflows', items: [WIZARD_TYPE], scope: WIZARD_TYPE } });
    expect(errors).toBeUndefined();
    expect(data?.configPresetPartialImport.counts).toEqual({ created: 0, overwritten: 0, skipped: 1, failed: 0 });
  });
});
