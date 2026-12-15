import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import { buildZip, itemFile, metadataFile } from '../../../../utils/configPresetBundle';
import { createUploadFromBuffer, queryAsAdmin, queryAsAdminWithSuccess } from '../../../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { getClientBase } from '../../../../../src/database/redis';
import { findAllStatusTemplates, statusTemplateDelete } from '../../../../../src/domain/status';
import { addGroup } from '../../../../../src/domain/grant';
import { findAllGroups, groupDelete } from '../../../../../src/domain/group';
import * as enterpriseEdition from '../../../../../src/enterprise-edition/ee';
import { deleteWorkflowDefinition, getWorkflowDefinition, saveAndPublishWorkflowDefinition } from '../../../../../src/modules/workflow/domain/workflow-domain';
import { getStatusTemplateStandardId } from '../../../../../src/modules/statusTemplate/statusTemplate-import';
import { groupStandardId } from '../../../../../src/modules/user/group-import';
import { workflowsFamily } from '../../../../../src/modules/configPreset/registry/workflows-configPreset-registry';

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

const PREFIX = 'Bundled workflow';
const WIZARD_TYPE = 'Note';
const PARTIAL_TYPE = 'Opinion';
const REGISTRY_TYPE = 'Case-Rft';
const COPY_TYPE = 'Case-Incident';
const GROUP = `${PREFIX} group`;
// A status template referenced by a workflow cannot be deleted: each run has its own
const RUN = Date.now();
const OPEN = `${PREFIX} open ${RUN}`;
const CLOSED = `${PREFIX} closed ${RUN}`;
const UNKNOWN = `${PREFIX} unknown ${RUN}`;

const workflowConfiguration = (targetType: string, closed = CLOSED) => ({
  target_type: targetType,
  scope: 'GLOBAL',
  name: `${PREFIX} ${targetType} ${RUN}`,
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

const memberWorkflowConfiguration = (targetType: string, memberId: string) => {
  const configuration = workflowConfiguration(targetType);
  const [open, closed] = configuration.definition.states;
  return { ...configuration, definition: { ...configuration.definition, states: [{ ...open, onEnter: [{ type: 'updateAuthorizedMembers', params: { authorized_members: [{ id: memberId, access_right: 'view' }] } }] }, closed] } };
};
const groupFiles = () => [
  ['security_access/groups/group.json', itemFile('securityAccess.groups', groupStandardId(GROUP), { name: GROUP, roles: [], allowed_markings: [], default_marking: [], max_shareable_markings: [] })],
  [`customization/workflows/${COPY_TYPE}.json`, itemFile('customization.workflows', COPY_TYPE, memberWorkflowConfiguration(COPY_TYPE, groupStandardId(GROUP)))],
] as const;

const uploadZip = async (files: Record<string, string>) => {
  const result = await queryAsAdminWithSuccess({ query: UPLOAD_MUTATION, variables: { file: createUploadFromBuffer(await buildZip(files), 'bundle.zip') } });
  return result.data?.configPresetImportUpload.id as string;
};
const importData = async (fileId: string, dryRun = false, selections: unknown[] = [{ type: 'statusTemplates' }, { type: 'workflows' }]) => {
  const { data, errors } = await queryAsAdmin({ query: IMPORT_MUTATION, variables: { file_id: fileId, selections, dry_run: dryRun } });
  expect(errors).toBeUndefined();
  return data?.configPresetImport.results as { type: string; key: string; status: string; reason: string | null }[];
};
const partialFiles = () => Object.fromEntries([['metadata.json', metadataFile()], workflowFile(PARTIAL_TYPE, UNKNOWN), workflowFile(WIZARD_TYPE)]);
const partialUpload = async () => createUploadFromBuffer(await buildZip(partialFiles()), 'bundle.zip');

describe('Config preset import: workflows', () => {
  beforeAll(() => {
    vi.spyOn(enterpriseEdition, 'isEnterpriseEditionUpToDate').mockResolvedValue(true);
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue(undefined);
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    await queryAsAdmin({ query: gql`mutation ConfigPresetWorkflowsClear { configPresetImportSessionClear(delete_file: true) }` });
    await getClientBase().del(`config_preset_import_session_${ADMIN_USER.id}`);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, WIZARD_TYPE);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, PARTIAL_TYPE);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, REGISTRY_TYPE);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, COPY_TYPE);
    const groups = await findAllGroups(testContext, ADMIN_USER, {}) as { id: string; name: string }[];
    for (const group of groups.filter(({ name }) => name.startsWith(PREFIX))) {
      await groupDelete(testContext, ADMIN_USER, group.id).catch(() => undefined);
    }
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
    expect(await getWorkflowDefinition(testContext, ADMIN_USER, WIZARD_TYPE)).toMatchObject({ name: `${PREFIX} ${WIZARD_TYPE} ${RUN}`, published: true });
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

  it('lists the workflow with the status templates and the groups it goes through, and exports the group under its standard id', async () => {
    const templates = (await findAllStatusTemplates(testContext, ADMIN_USER, {})).filter(({ name }) => [OPEN, CLOSED].includes(name));
    const group = await addGroup(testContext, ADMIN_USER, { name: GROUP });
    const [openId, closedId] = [OPEN, CLOSED].map((name) => templates.find((template) => template.name === name)!.id);
    const definition = {
      name: `${PREFIX} ${REGISTRY_TYPE} ${RUN}`,
      initialState: openId,
      states: [{ statusId: openId, onEnter: [{ type: 'updateAuthorizedMembers', params: { authorized_members: [{ id: group.id, access_right: 'view' }] } }] }, { statusId: closedId }],
      transitions: [{ from: openId, to: closedId, event: 'close' }],
    };
    await saveAndPublishWorkflowDefinition(testContext, ADMIN_USER, REGISTRY_TYPE, JSON.stringify(definition));
    const [item] = await workflowsFamily.resolveItems(testContext, ADMIN_USER, [REGISTRY_TYPE], []);
    expect(item.dependsOn).toEqual(expect.arrayContaining([
      { type: 'statusTemplates', id: getStatusTemplateStandardId(OPEN) },
      { type: 'statusTemplates', id: getStatusTemplateStandardId(CLOSED) },
      { type: 'groups', id: groupStandardId(GROUP) },
    ]));
    expect(item.dependsOn).toHaveLength(3);
    const exported = await item.exporter(testContext, ADMIN_USER) as { definition: { states: { onEnter?: { params: { authorized_members: { id: string }[] } }[] }[] } };
    expect(exported.definition.states[0].onEnter?.[0].params.authorized_members[0].id).toEqual(groupStandardId(GROUP));
    expect(JSON.stringify(exported)).not.toContain(group.id);
  });

  it('publishes a workflow that refers to a group imported as a copy on the copy, never on the group it was exported from', async () => {
    const original = (await findAllGroups(testContext, ADMIN_USER, {}) as { id: string; name: string }[]).find(({ name }) => name === GROUP)!;
    const files = Object.fromEntries([['metadata.json', metadataFile()], templateFile(OPEN), templateFile(CLOSED), ...groupFiles()]);
    const selections = [{ type: 'statusTemplates' }, { type: 'groups', item_modes: [{ key: groupStandardId(GROUP), mode: 'COPY' }] }, { type: 'workflows' }];
    const fileId = await uploadZip(files);
    const results = await importData(fileId, false, selections);
    expect(results.find(({ type }) => type === 'groups')).toMatchObject({ status: 'CREATED' });
    expect(results.find(({ type }) => type === 'workflows')).toMatchObject({ key: COPY_TYPE, status: 'CREATED' });
    const copy = (await findAllGroups(testContext, ADMIN_USER, {}) as { id: string; name: string }[]).find(({ name }) => name === `${GROUP} (1)`)!;
    expect(copy.id).not.toEqual(original.id);
    const published = await getWorkflowDefinition(testContext, ADMIN_USER, COPY_TYPE);
    const members = published?.states.flatMap(({ onEnter }) => onEnter ?? []).flatMap((action) => (action.params as { authorized_members: { id: string }[] }).authorized_members);
    expect(members).toEqual([{ id: copy.id, access_right: 'view' }]);
  });
});
