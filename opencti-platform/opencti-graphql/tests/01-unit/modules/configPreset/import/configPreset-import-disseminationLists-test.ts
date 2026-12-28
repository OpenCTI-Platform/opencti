import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/disseminationList/disseminationList-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/disseminationList/disseminationList-import')>()),
  importDisseminationList: vi.fn(),
}));

import { importDisseminationList } from '../../../../../src/modules/disseminationList/disseminationList-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { plannedNamesOf } from '../../../../../src/modules/configPreset/registry/common-configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'disseminationLists')!;
// The id of a bundle item is the standard id of the platform it comes from: random, it says nothing of the content
const BUNDLE_ID = 'disseminationlist--3f1e2d4c-5b6a-4978-8c9d-0e1f2a3b4c5d';
const configuration = { name: 'SOC analysts', description: 'Analysts', emails: ['analyst@example.com'] };
const item = (config: Record<string, unknown> = configuration): ConfigPresetBundleItem => ({
  type: 'securityAccess.disseminationLists',
  id: BUNDLE_ID,
  path: `security_access/dissemination_lists/${BUNDLE_ID}.json`,
  configuration: config,
});
const computed = {} as ConfigPresetComputedItem;
let plan: ConfigPresetImportPlan;

beforeEach(() => {
  vi.resetAllMocks();
  plan = { created: new Set() };
});

describe('Dissemination lists import (registry)', () => {
  it('is importable and offers the choice between overwriting a list and adding a copy of it', () => {
    expect(family.importer).toBeDefined();
    expect(family.importModes).toEqual([ConfigImportMode.Overwrite, ConfigImportMode.Copy]);
  });

  it('shares the names that the earlier items of a dry run reserve through the plan, the same set for every item of the plan', async () => {
    vi.mocked(importDisseminationList).mockResolvedValue({ status: 'created', exists: true, reason: 'Added as "SOC analysts (1)"' });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Copy);
    const reservedNames = plannedNamesOf(plan, 'disseminationLists');
    expect(importDisseminationList).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Copy, dryRun: true, reservedNames });
    expect(result).toMatchObject({ status: 'created', exists: true, conflict: true, reason: 'Added as "SOC analysts (1)"' });
    await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Copy);
    expect(vi.mocked(importDisseminationList).mock.calls[1][3].reservedNames).toBe(reservedNames);
  });

  it('computes the item with a dry run of the module, named by its name, whatever its bundle id', async () => {
    vi.mocked(importDisseminationList).mockResolvedValue({ status: 'overwritten', exists: true });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite);
    expect(importDisseminationList).toHaveBeenCalledWith(context, user, configuration, expect.objectContaining({ mode: ConfigImportMode.Overwrite, dryRun: true }));
    expect(result).toMatchObject({ label: 'SOC analysts', translatable: false, status: 'overwritten', exists: true, conflict: true });
  });

  it('reports a list that does not exist as created, without conflict', async () => {
    vi.mocked(importDisseminationList).mockResolvedValue({ status: 'created', exists: false });
    expect(await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite)).toMatchObject({ status: 'created', exists: false, conflict: false });
  });

  it('shows the code of a refusal of the module', async () => {
    vi.mocked(importDisseminationList).mockResolvedValue({ status: 'failed', code: 'ambiguous', reason: 'Several dissemination lists have this name', exists: true });
    expect(await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite))
      .toMatchObject({ status: 'failed', code: 'ambiguous', reason: 'Several dissemination lists have this name' });
  });

  it.each([
    ['without a name', {}],
    ['with a blank name', { name: '   ' }],
    ['with a name that is not a string', { name: 12 }],
  ])('leaves a configuration %s to the module, which refuses it, and names the item by its id', async (_name, config) => {
    vi.mocked(importDisseminationList).mockResolvedValue({ status: 'failed', code: 'invalid', reason: 'name: Invalid input', exists: false });
    expect(await family.importer!.compute(context, user, item(config), plan, ConfigImportMode.Overwrite)).toMatchObject({ status: 'failed', label: BUNDLE_ID, reason: 'name: Invalid input' });
    expect(importDisseminationList).toHaveBeenCalledOnce();
  });

  it('applies through the module, reports a status that differs from the computed one, and throws on a failure', async () => {
    vi.mocked(importDisseminationList).mockResolvedValueOnce({ status: 'created', exists: false });
    expect(await family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    expect(importDisseminationList).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite });
    // Created by another import since the dry run
    vi.mocked(importDisseminationList).mockResolvedValueOnce({ status: 'skipped', code: 'unchanged', reason: 'Already up to date', exists: true });
    expect(await family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan))
      .toEqual({ status: 'skipped', reason: 'Already up to date' });
    vi.mocked(importDisseminationList).mockResolvedValueOnce({ status: 'failed', code: 'invalid', reason: 'name: Invalid input', exists: false });
    await expect(family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).rejects.toThrow('name: Invalid input');
  });

  it('reports the name a copy is actually added as when it differs from the computed one, with the same status', async () => {
    // An earlier copy computed as "SOC analysts (1)" failed to write: its name stays free on the platform
    const computedCopy = { ...computed, status: 'created', reason: 'Added as "SOC analysts (2)"' } as ConfigPresetComputedItem;
    vi.mocked(importDisseminationList).mockResolvedValueOnce({ status: 'created', exists: true, reason: 'Added as "SOC analysts (1)"' });
    expect(await family.importer!.apply(context, user, item(), computedCopy, ConfigImportMode.Copy, plan)).toEqual({ status: 'created', reason: 'Added as "SOC analysts (1)"' });
    vi.mocked(importDisseminationList).mockResolvedValueOnce({ status: 'created', exists: true, reason: 'Added as "SOC analysts (2)"' });
    expect(await family.importer!.apply(context, user, item(), computedCopy, ConfigImportMode.Copy, plan)).toBeUndefined();
  });
});
