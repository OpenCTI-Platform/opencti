import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/workflow/workflow-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/workflow/workflow-import')>()),
  importConfigPresetWorkflow: vi.fn(),
}));

import { importConfigPresetWorkflow } from '../../../../../src/modules/workflow/workflow-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'workflows')!;
const TEMPLATE = 'status-template--0e9a4f4b-7a62-5a1a-9d0c-2f8e8f3b8c11';
const GROUP = 'group--3f2c3e61-7a62-5a1a-9d0c-2f8e8f3b8c11';
const COPIED_GROUP = 'group--4f2c3e61-7a62-5a1a-9d0c-2f8e8f3b8c11';
const newPlan = (): ConfigPresetImportPlan => ({ created: new Set(), targets: new Map() });
const item = (configuration: Record<string, unknown>, id = 'Report'): ConfigPresetBundleItem => ({
  type: 'workflows',
  id,
  path: `customization/workflows/${id}.json`,
  configuration,
});
const workflow = (targetType = 'Report', scope = 'GLOBAL') => ({ target_type: targetType, scope, name: 'Review', definition: { initialState: TEMPLATE, transitions: [] } });

beforeEach(() => {
  vi.resetAllMocks();
});

describe('Workflows import (registry)', () => {
  it('is importable in the customization group, overwrite only, and scoped by entity type, after the status templates and the groups', () => {
    expect(family.importer).toBeDefined();
    expect(family.group.id).toBe('customization');
    expect(family.importModes).toBeUndefined();
    expect(family.requiresEnterpriseEdition).toBeUndefined();
    expect(family.scopeKey).toBe('target_type');
    const order = CONFIG_PRESET_FAMILIES.map(({ id }) => id);
    expect(order.indexOf('workflows')).toBeGreaterThan(order.indexOf('statusTemplates'));
    expect(order.indexOf('workflows')).toBeGreaterThan(order.indexOf('groups'));
  });

  it('computes with a dry run that knows what the earlier items create and where a copied group is written', async () => {
    vi.mocked(importConfigPresetWorkflow).mockResolvedValue({ status: 'overwritten', exists: true });
    const plan = newPlan();
    plan.created.add(`statusTemplates/${TEMPLATE}`);
    plan.targets?.set(`groups/${GROUP}`, COPIED_GROUP);
    const result = await family.importer!.compute(context, user, item(workflow()), plan, ConfigImportMode.Overwrite);
    expect(importConfigPresetWorkflow).toHaveBeenCalledWith(context, user, workflow(), {
      mode: ConfigImportMode.Overwrite,
      dryRun: true,
      plannedIds: new Set([TEMPLATE, COPIED_GROUP]),
      targets: new Map([[GROUP, COPIED_GROUP]]),
    });
    expect(result).toMatchObject({ label: 'Report', translatable: false, status: 'overwritten', exists: true, conflict: true });
  });

  it('names the request access workflow of the RFI cases by its scope', async () => {
    vi.mocked(importConfigPresetWorkflow).mockResolvedValue({ status: 'created', exists: false });
    const result = await family.importer!.compute(context, user, item(workflow('Case-Rfi', 'REQUEST_ACCESS'), 'Case-Rfi.request_access'), newPlan(), ConfigImportMode.Overwrite);
    expect(result).toMatchObject({ label: 'Case-Rfi (request access)', status: 'created' });
  });

  it('fails an item whose id is not its entity type and scope, without asking the module', async () => {
    const result = await family.importer!.compute(context, user, item(workflow('Case-Rfi', 'REQUEST_ACCESS'), 'Case-Rfi'), newPlan(), ConfigImportMode.Overwrite);
    expect(result).toMatchObject({ status: 'failed', reason: 'The id of the item is not its entity type and scope' });
    expect(importConfigPresetWorkflow).not.toHaveBeenCalled();
  });

  it('reports the failure of the module with its reason', async () => {
    vi.mocked(importConfigPresetWorkflow).mockResolvedValue({ status: 'failed', code: 'missing_references', reason: 'Missing references: In review', exists: true });
    expect(await family.importer!.compute(context, user, item(workflow()), newPlan(), ConfigImportMode.Overwrite))
      .toMatchObject({ status: 'failed', code: 'missing_references', reason: 'Missing references: In review' });
  });

  it('applies through the module without a dry run, and throws on a failure', async () => {
    const computed = { status: 'overwritten' } as ConfigPresetComputedItem;
    vi.mocked(importConfigPresetWorkflow).mockResolvedValueOnce({ status: 'overwritten', exists: true });
    expect(await family.importer!.apply(context, user, item(workflow()), computed, ConfigImportMode.Overwrite, newPlan())).toBeUndefined();
    expect(importConfigPresetWorkflow).toHaveBeenCalledWith(context, user, workflow(), { mode: ConfigImportMode.Overwrite, targets: new Map() });
    vi.mocked(importConfigPresetWorkflow).mockResolvedValueOnce({ status: 'failed', code: 'publish_refused', reason: 'Cannot publish', exists: true });
    await expect(family.importer!.apply(context, user, item(workflow()), computed, ConfigImportMode.Overwrite, newPlan())).rejects.toThrow('Cannot publish');
  });
});
