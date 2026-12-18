import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import { createStatusTemplate, statusTemplateDelete } from '../../../../src/domain/status';
import { StatusScope } from '../../../../src/generated/graphql';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import * as workflowValidation from '../../../../src/modules/workflow/workflow-validation';
import * as enterpriseEdition from '../../../../src/enterprise-edition/ee';
import {
  deleteWorkflowDefinition,
  findWorkflowNameConflict,
  getWorkflowConfig,
  getWorkflowDefinition,
  setWorkflowDefinition,
} from '../../../../src/modules/workflow/domain/workflow-domain';
import { exportConfigPresetWorkflow, findPublishedWorkflows, loadScopedWorkflowDefinition } from '../../../../src/modules/workflow/workflow-export';
import { importConfigPresetWorkflow } from '../../../../src/modules/workflow/workflow-import';
import { getStatusTemplateStandardId } from '../../../../src/modules/statusTemplate/statusTemplate-import';

const TYPE = 'Grouping';
const PREFIX = 'Workflow import';
const RUN = Date.now();
const OPEN = `${PREFIX} open ${RUN}`;
const CLOSED = `${PREFIX} closed ${RUN}`;
const MISSING = `${PREFIX} missing ${RUN}`;
const ACCESS_OPEN = `${PREFIX} access open ${RUN}`;
const ACCESS_APPROVED = `${PREFIX} access approved ${RUN}`;
const ACCESS_DECLINED = `${PREFIX} access declined ${RUN}`;
const NEVER_PUBLISHED = `${PREFIX} never published ${RUN}`;
const REQUEST_ACCESS = 'REQUEST_ACCESS';

const definitionOf = (open: string, closed: string, event = 'close') => ({
  initialState: open,
  states: [{ statusId: open }, { statusId: closed }],
  transitions: [{ from: open, to: closed, event }],
});
const configuration = (overrides: Record<string, unknown> = {}) => ({
  target_type: TYPE,
  scope: 'GLOBAL',
  name: `${PREFIX} definition ${RUN}`,
  definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED)),
  references: { [getStatusTemplateStandardId(MISSING)]: MISSING },
  ...overrides,
});
const importWorkflow = (config: unknown, dryRun = false) => importConfigPresetWorkflow(testContext, ADMIN_USER, config, { mode: ConfigImportMode.Overwrite, dryRun });
const hasPendingDraft = (stored: Awaited<ReturnType<typeof storedDefinition>>) => !!stored?.draft_version && stored.draft_version.id !== stored.published_version?.id;
const storedDefinition = async () => loadScopedWorkflowDefinition(testContext, await getWorkflowConfig(testContext, ADMIN_USER, TYPE), StatusScope.Global);
const storedCaseRfi = async (scope: StatusScope) => loadScopedWorkflowDefinition(testContext, await getWorkflowConfig(testContext, ADMIN_USER, 'Case-Rfi'), scope);
const requestAccessConfiguration = () => {
  const [open, approved, declined] = [ACCESS_OPEN, ACCESS_APPROVED, ACCESS_DECLINED].map(getStatusTemplateStandardId);
  return configuration({
    target_type: 'Case-Rfi',
    scope: REQUEST_ACCESS,
    name: `${PREFIX} request access ${RUN}`,
    definition: {
      initialState: open,
      states: [
        { statusId: open },
        { statusId: approved, requestAccessOutcome: 'APPROVED', onEnter: [{ type: 'shareRequestedEntities', params: { organizations: ['AUTHOR'] } }] },
        { statusId: declined, requestAccessOutcome: 'DECLINED' },
      ],
      transitions: [{ from: open, to: approved, event: 'Accept' }, { from: open, to: declined, event: 'Reject' }],
    },
    references: {},
  });
};

describe('Workflow import from a configuration bundle', () => {
  const templateIds: string[] = [];

  beforeAll(async () => {
    for (const name of [OPEN, CLOSED, ACCESS_OPEN, ACCESS_APPROVED, ACCESS_DECLINED]) {
      templateIds.push((await createStatusTemplate(testContext, ADMIN_USER, { name, color: '#000000' })).id);
    }
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    await deleteWorkflowDefinition(testContext, ADMIN_USER, TYPE);
    await deleteWorkflowDefinition(testContext, ADMIN_USER, 'Case-Rfi', StatusScope.RequestAccess);
    for (const id of templateIds) {
      await statusTemplateDelete(testContext, ADMIN_USER, id).catch(() => undefined);
    }
  });

  it('refuses an invalid configuration, a scope the entity type does not have and an entity type without workflow', async () => {
    expect(await importWorkflow({ target_type: TYPE })).toMatchObject({ status: 'failed', code: 'invalid' });
    expect(await importWorkflow(configuration({ scope: 'REQUEST_ACCESS' }))).toMatchObject({ status: 'failed', code: 'entity_type' });
    expect(await importWorkflow(configuration({ target_type: 'Unknown-Type' }))).toMatchObject({ status: 'failed', code: 'entity_type' });
  });

  it('fails a workflow that refers to a status template the platform does not have, named by the bundle', async () => {
    const result = await importWorkflow(configuration({ definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(MISSING)) }));
    expect(result).toMatchObject({ status: 'failed', code: 'missing_references', reason: `Missing references: ${MISSING}` });
    expect(await storedDefinition()).toBeUndefined();
  });

  it('fails a workflow that does not validate, and writes nothing', async () => {
    const definition = definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED));
    definition.transitions.push({ ...definition.transitions[0] });
    const result = await importWorkflow(configuration({ definition }));
    expect(result).toMatchObject({ status: 'failed', code: 'validation' });
    expect(await storedDefinition()).toBeUndefined();
  });

  it('fails a workflow with an unknown action as an item, without throwing', async () => {
    const definition = definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED));
    const withAction = { ...definition, states: [{ ...definition.states[0], onEnter: [{ type: 'unknownAction' }] }, definition.states[1]] };
    expect(await importWorkflow(configuration({ definition: withAction }))).toMatchObject({ status: 'failed', code: 'validation' });
  });

  it('refuses a workflow whose only Enterprise Edition feature is a condition or an action when the edition is not valid, and writes nothing', async () => {
    vi.spyOn(enterpriseEdition, 'isEnterpriseEditionUpToDate').mockResolvedValue(false);
    const [open, closed] = [getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED)];
    const definition = definitionOf(open, closed);
    const conditions = { filters: { mode: 'and', filters: [{ key: 'entity_type', values: ['Grouping'], operator: 'eq', mode: 'or' }], filterGroups: [] } };
    const withCondition = { ...definition, transitions: [{ ...definition.transitions[0], conditions }] };
    const action = { type: 'updateAuthorizedMembers', params: { authorized_members: [{ id: 'CREATOR', access_right: 'view' }] } };
    const withAction = { ...definition, states: [{ ...definition.states[0], onEnter: [action] }, definition.states[1]] };
    try {
      expect(await importWorkflow(configuration({ definition: withCondition }))).toMatchObject({ status: 'failed', code: 'enterprise_edition' });
      expect(await importWorkflow(configuration({ definition: withAction }))).toMatchObject({ status: 'failed', code: 'enterprise_edition' });
      expect(await storedDefinition()).toBeUndefined();
    } finally {
      vi.restoreAllMocks();
    }
  });

  it('still validates, in a dry run, a workflow that refers to a status template an earlier item creates', async () => {
    const definition = definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(MISSING));
    const plannedIds = new Set([getStatusTemplateStandardId(MISSING)]);
    const dryRun = (config: unknown) => importConfigPresetWorkflow(testContext, ADMIN_USER, config, { mode: ConfigImportMode.Overwrite, dryRun: true, plannedIds });
    expect(await dryRun(configuration({ definition }))).toMatchObject({ status: 'created' });
    definition.transitions.push({ ...definition.transitions[0] });
    expect(await dryRun(configuration({ definition }))).toMatchObject({ status: 'failed', code: 'validation' });
  });

  it('decides the creation in a dry run without writing, then creates and publishes the workflow with the ids of the platform', async () => {
    expect(await importWorkflow(configuration(), true)).toMatchObject({ status: 'created', exists: false });
    expect(await storedDefinition()).toBeUndefined();
    expect(await importWorkflow(configuration())).toMatchObject({ status: 'created', exists: false });
    const published = await getWorkflowDefinition(testContext, ADMIN_USER, TYPE);
    expect(published).toMatchObject({ name: `${PREFIX} definition ${RUN}`, published: true, initialState: templateIds[0] });
    expect(published?.transitions).toEqual([expect.objectContaining({ from: templateIds[0], to: templateIds[1], event: 'close' })]);
  });

  it('skips the same workflow, and exports it back with the standard ids of its status templates', async () => {
    expect(await importWorkflow(configuration())).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    const workflow = (await findPublishedWorkflows(testContext)).find(({ targetType }) => targetType === TYPE);
    const exported = await exportConfigPresetWorkflow(testContext, workflow!);
    expect(exported).toMatchObject({ target_type: TYPE, scope: 'GLOBAL', name: `${PREFIX} definition ${RUN}`, definition: configuration().definition });
    expect(exported.references).toMatchObject({ [getStatusTemplateStandardId(OPEN)]: OPEN, [getStatusTemplateStandardId(CLOSED)]: CLOSED });
    expect(await importWorkflow(exported)).toMatchObject({ status: 'skipped', code: 'unchanged' });
  });

  it('overwrites and publishes a changed workflow', async () => {
    const changed = configuration({ definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED), 'finish') });
    expect(await importWorkflow(changed)).toMatchObject({ status: 'overwritten', exists: true });
    expect((await getWorkflowDefinition(testContext, ADMIN_USER, TYPE))?.transitions[0]).toMatchObject({ event: 'finish' });
    expect(hasPendingDraft(await storedDefinition())).toBe(false);
  });

  it('skips the same Enterprise Edition workflow when the edition is no longer valid', async () => {
    const changed = configuration({ definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED), 'finish') });
    const conditions = { filters: { mode: 'and', filters: [{ key: 'entity_type', values: ['Grouping'], operator: 'eq', mode: 'or' }], filterGroups: [] } };
    const { definition } = changed as { definition: ReturnType<typeof definitionOf> };
    const enterprise = configuration({ definition: { ...definition, transitions: [{ ...definition.transitions[0], conditions }] } });
    try {
      vi.spyOn(enterpriseEdition, 'isEnterpriseEditionUpToDate').mockResolvedValue(true);
      vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue(undefined);
      expect(await importWorkflow(enterprise)).toMatchObject({ status: 'overwritten' });
      vi.spyOn(enterpriseEdition, 'isEnterpriseEditionUpToDate').mockResolvedValue(false);
      expect(await importWorkflow(enterprise)).toMatchObject({ status: 'skipped', code: 'unchanged' });
    } finally {
      vi.restoreAllMocks();
    }
    expect(await importWorkflow(changed)).toMatchObject({ status: 'overwritten' });
  });

  it('refuses a workflow of another entity type that takes the name of a published workflow, and leaves that workflow as it is', async () => {
    const before = await storedDefinition();
    const result = await importWorkflow(configuration({ target_type: 'Report', name: `${PREFIX} definition ${RUN}` }), true);
    expect(result).toMatchObject({ status: 'failed', code: 'name_conflict' });
    expect(await storedDefinition()).toEqual(before);
  });

  it('leaves no draft and keeps the name when the publication is refused, and reports why', async () => {
    // The import, then the save, validate the definition; the publication refuses it
    vi.spyOn(workflowValidation, 'validateWorkflowDefinitionData')
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([{ type: 'X', message: 'Refused' } as never]);
    const changed = configuration({ name: `${PREFIX} renamed ${RUN}`, definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED), 'other') });
    expect(await importWorkflow(changed)).toMatchObject({ status: 'failed', code: 'publish_refused', reason: 'Cannot publish workflow with validation errors: Refused' });
    const stored = await storedDefinition();
    expect(hasPendingDraft(stored)).toBe(false);
    expect(stored?.name).toBe(`${PREFIX} definition ${RUN}`);
    expect((await getWorkflowDefinition(testContext, ADMIN_USER, TYPE))?.transitions[0]).toMatchObject({ event: 'finish' });
  });

  it('replaces the unpublished draft of a workflow on import, and says so', async () => {
    await setWorkflowDefinition(testContext, ADMIN_USER, TYPE, JSON.stringify({ ...definitionOf(templateIds[0], templateIds[1], 'draft'), name: `${PREFIX} definition ${RUN}` }));
    expect(hasPendingDraft(await storedDefinition())).toBe(true);
    const changed = configuration({ definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED), 'again') });
    expect(await importWorkflow(changed)).toMatchObject({
      status: 'overwritten',
      reason: 'The unpublished draft of the workflow is replaced, it stays in the history of the versions',
    });
    expect(hasPendingDraft(await storedDefinition())).toBe(false);
    expect((await getWorkflowDefinition(testContext, ADMIN_USER, TYPE))?.transitions[0]).toMatchObject({ event: 'again' });
  });

  it('removes the workflow it created when the publication is refused', async () => {
    await deleteWorkflowDefinition(testContext, ADMIN_USER, TYPE);
    expect(await storedDefinition()).toBeUndefined();
    vi.spyOn(workflowValidation, 'validateWorkflowDefinitionData')
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([{ type: 'X', message: 'Refused' } as never]);
    expect(await importWorkflow(configuration({ name: NEVER_PUBLISHED }))).toMatchObject({ status: 'failed', code: 'publish_refused', exists: false });
    vi.restoreAllMocks();
    expect(await storedDefinition()).toBeUndefined();
    expect(await findWorkflowNameConflict(testContext, ADMIN_USER, NEVER_PUBLISHED, undefined)).toBeUndefined();
  });

  it('imports the request access workflow of the RFI cases without touching their global workflow, and exports it back', async () => {
    vi.spyOn(enterpriseEdition, 'isEnterpriseEditionUpToDate').mockResolvedValue(true);
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue(undefined);
    const globalBefore = await storedCaseRfi(StatusScope.Global);
    expect(await importWorkflow(requestAccessConfiguration())).toMatchObject({ status: 'created', exists: false });
    const imported = await storedCaseRfi(StatusScope.RequestAccess);
    expect(imported).toMatchObject({ name: `${PREFIX} request access ${RUN}` });
    expect(hasPendingDraft(imported)).toBe(false);
    expect(imported?.published_version).toBeDefined();
    expect((await storedCaseRfi(StatusScope.Global))?.id).toEqual(globalBefore?.id);
    expect((await storedCaseRfi(StatusScope.Global))?.published_version).toEqual(globalBefore?.published_version);
    const workflow = (await findPublishedWorkflows(testContext)).find(({ targetType, scope }) => targetType === 'Case-Rfi' && scope === StatusScope.RequestAccess);
    const exported = await exportConfigPresetWorkflow(testContext, workflow!);
    expect(exported).toMatchObject({ target_type: 'Case-Rfi', scope: REQUEST_ACCESS, name: `${PREFIX} request access ${RUN}`, definition: requestAccessConfiguration().definition });
    expect(await importWorkflow(exported)).toMatchObject({ status: 'skipped', code: 'unchanged' });
    vi.restoreAllMocks();
  });

  it('fails a workflow that keeps an internal id of the platform it was exported from', async () => {
    const definition = definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED));
    const foreign = '0b6f5c8e-3a2d-4c1e-9f7a-1d2e3f4a5b6c';
    const withMembers = { ...definition, states: [{ ...definition.states[0], onEnter: [{ type: 'updateAuthorizedMembers', params: { authorized_members: [{ id: foreign, access_right: 'view' }] } }] }, definition.states[1]] };
    expect(await importWorkflow(configuration({ definition: withMembers }))).toMatchObject({ status: 'failed', code: 'missing_references', reason: `Missing references: ${foreign}` });
  });
});
