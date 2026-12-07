import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import { createStatusTemplate, statusTemplateDelete } from '../../../../src/domain/status';
import { StatusScope } from '../../../../src/generated/graphql';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import * as workflowValidation from '../../../../src/modules/workflow/workflow-validation';
import { deleteWorkflowDefinition, getWorkflowConfig, getWorkflowDefinition } from '../../../../src/modules/workflow/domain/workflow-domain';
import { exportConfigPresetWorkflow, findPublishedWorkflows, loadScopedWorkflowDefinition } from '../../../../src/modules/workflow/workflow-export';
import { importConfigPresetWorkflow } from '../../../../src/modules/workflow/workflow-import';
import { getStatusTemplateStandardId } from '../../../../src/modules/statusTemplate/statusTemplate-import';

const TYPE = 'Grouping';
const PREFIX = 'Workflow import';
const RUN = Date.now();
const OPEN = `${PREFIX} open ${RUN}`;
const CLOSED = `${PREFIX} closed ${RUN}`;
const MISSING = `${PREFIX} missing ${RUN}`;

const definitionOf = (open: string, closed: string, event = 'close') => ({
  initialState: open,
  states: [{ statusId: open }, { statusId: closed }],
  transitions: [{ from: open, to: closed, event }],
});
const configuration = (overrides: Record<string, unknown> = {}) => ({
  target_type: TYPE,
  scope: 'GLOBAL',
  name: `${PREFIX} definition`,
  definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED)),
  references: { [getStatusTemplateStandardId(MISSING)]: MISSING },
  ...overrides,
});
const importWorkflow = (config: unknown, dryRun = false) => importConfigPresetWorkflow(testContext, ADMIN_USER, config, { mode: ConfigImportMode.Overwrite, dryRun });
const hasPendingDraft = (stored: Awaited<ReturnType<typeof storedDefinition>>) => !!stored?.draft_version && stored.draft_version.id !== stored.published_version?.id;
const storedDefinition = async () => loadScopedWorkflowDefinition(testContext, await getWorkflowConfig(testContext, ADMIN_USER, TYPE), StatusScope.Global);

describe('Workflow import from a configuration bundle', () => {
  const templateIds: string[] = [];

  beforeAll(async () => {
    for (const name of [OPEN, CLOSED]) {
      templateIds.push((await createStatusTemplate(testContext, ADMIN_USER, { name, color: '#000000' })).id);
    }
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    await deleteWorkflowDefinition(testContext, ADMIN_USER, TYPE);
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
    expect(published).toMatchObject({ name: `${PREFIX} definition`, published: true, initialState: templateIds[0] });
    expect(published?.transitions).toEqual([expect.objectContaining({ from: templateIds[0], to: templateIds[1], event: 'close' })]);
  });

  it('skips the same workflow, and exports it back with the standard ids of its status templates', async () => {
    expect(await importWorkflow(configuration())).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    const workflow = (await findPublishedWorkflows(testContext)).find(({ targetType }) => targetType === TYPE);
    const exported = await exportConfigPresetWorkflow(testContext, workflow!);
    expect(exported).toMatchObject({ target_type: TYPE, scope: 'GLOBAL', name: `${PREFIX} definition`, definition: configuration().definition });
    expect(exported.references).toMatchObject({ [getStatusTemplateStandardId(OPEN)]: OPEN, [getStatusTemplateStandardId(CLOSED)]: CLOSED });
    expect(await importWorkflow(exported)).toMatchObject({ status: 'skipped', code: 'unchanged' });
  });

  it('overwrites and publishes a changed workflow', async () => {
    const changed = configuration({ definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED), 'finish') });
    expect(await importWorkflow(changed)).toMatchObject({ status: 'overwritten', exists: true });
    expect((await getWorkflowDefinition(testContext, ADMIN_USER, TYPE))?.transitions[0]).toMatchObject({ event: 'finish' });
    expect(hasPendingDraft(await storedDefinition())).toBe(false);
  });

  it('leaves no draft and keeps the name when the publication is refused, and reports why', async () => {
    // The import, then the save, validate the definition; the publication refuses it
    vi.spyOn(workflowValidation, 'validateWorkflowDefinitionData')
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([{ type: 'X', message: 'Refused' } as never]);
    const changed = configuration({ name: `${PREFIX} renamed`, definition: definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED), 'other') });
    expect(await importWorkflow(changed)).toMatchObject({ status: 'failed', code: 'publish_refused', reason: 'Cannot publish workflow with validation errors: Refused' });
    const stored = await storedDefinition();
    expect(hasPendingDraft(stored)).toBe(false);
    expect(stored?.name).toBe(`${PREFIX} definition`);
    expect((await getWorkflowDefinition(testContext, ADMIN_USER, TYPE))?.transitions[0]).toMatchObject({ event: 'finish' });
  });

  it('fails a workflow that keeps an internal id of the platform it was exported from', async () => {
    const definition = definitionOf(getStatusTemplateStandardId(OPEN), getStatusTemplateStandardId(CLOSED));
    const foreign = '0b6f5c8e-3a2d-4c1e-9f7a-1d2e3f4a5b6c';
    const withMembers = { ...definition, states: [{ ...definition.states[0], onEnter: [{ type: 'updateAuthorizedMembers', params: { authorized_members: [{ id: foreign, access_right: 'view' }] } }] }, definition.states[1]] };
    expect(await importWorkflow(configuration({ definition: withMembers }))).toMatchObject({ status: 'failed', code: 'missing_references', reason: `Missing references: ${foreign}` });
  });
});
