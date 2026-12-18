import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/savedFilter/savedFilter-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/savedFilter/savedFilter-import')>()),
  importSavedFilter: vi.fn(),
}));

import { importSavedFilter } from '../../../../../src/modules/savedFilter/savedFilter-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { plannedNamesOf } from '../../../../../src/modules/configPreset/registry/common-configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';
import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../../../src/config/conf';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'savedFilters')!;
const BUNDLE_ID = 'savedfilter--3f1e2d4c-5b6a-4978-8c9d-0e1f2a3b4c5d';
const configuration = { name: 'Phishing', scope: 'reports', filters: { mode: 'and', filters: [], filterGroups: [] }, authorized_members: [] };
const item = (config: Record<string, unknown> = configuration): ConfigPresetBundleItem => ({
  type: 'customization.savedFilters',
  id: BUNDLE_ID,
  path: `customization/saved_filters/${BUNDLE_ID}.json`,
  configuration: config,
});
const computed = {} as ConfigPresetComputedItem;
let plan: ConfigPresetImportPlan;

beforeEach(() => {
  vi.resetAllMocks();
  plan = { created: new Set() };
});

describe('Saved filters import (registry)', () => {
  it('is importable, behind the feature flag, with the choice between overwriting and adding a copy', () => {
    expect(family.importer).toBeDefined();
    expect(family.importModes).toEqual([ConfigImportMode.Overwrite, ConfigImportMode.Copy]);
    expect(family.scopeKey).toBe('scope');
    expect(family.directory).toBe('customization/saved_filters');
    expect(family.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  it('computes with a dry run of the module, with the names, the planned ids and the targets of the plan', async () => {
    plan.created.add('labels/label--11111111-1111-4111-8111-111111111111');
    plan.targets = new Map([['groups/group--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'], ['groups/group--cccccccc-cccc-4ccc-8ccc-cccccccccccc', null]]);
    vi.mocked(importSavedFilter).mockResolvedValue({ status: 'created', exists: false });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite);
    const reservedNames = plannedNamesOf(plan, 'savedFilters');
    expect(importSavedFilter).toHaveBeenCalledWith(context, user, configuration, {
      mode: ConfigImportMode.Overwrite,
      dryRun: true,
      reservedNames,
      bundleKeys: plannedNamesOf(plan, 'savedFilters.bundle'),
      plannedIds: new Set(['label--11111111-1111-4111-8111-111111111111', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']),
      targets: new Map([['group--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'], ['group--cccccccc-cccc-4ccc-8ccc-cccccccccccc', null]]),
    });
    expect(result).toMatchObject({ label: 'Phishing (reports)', translatable: false, status: 'created', exists: false, conflict: false });
  });

  it('shares the same set of reserved names between the items of the plan', async () => {
    vi.mocked(importSavedFilter).mockResolvedValue({ status: 'created', exists: true, reason: 'Added as "Phishing (1)"' });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Copy);
    await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Copy);
    expect(vi.mocked(importSavedFilter).mock.calls[1][3].reservedNames).toBe(vi.mocked(importSavedFilter).mock.calls[0][3].reservedNames);
    expect(vi.mocked(importSavedFilter).mock.calls[0][3].reservedNames).toBe(plannedNamesOf(plan, 'savedFilters'));
    expect(result).toMatchObject({ status: 'created', exists: true, conflict: true, reason: 'Added as "Phishing (1)"' });
  });

  it('shares the same set of bundle keys between the items of the plan, apart from the reserved names', async () => {
    vi.mocked(importSavedFilter).mockResolvedValue({ status: 'created', exists: false });
    await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite);
    await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite);
    const [first, second] = vi.mocked(importSavedFilter).mock.calls.map((call) => call[3]);
    expect(second.bundleKeys).toBe(first.bundleKeys);
    expect(first.bundleKeys).toBe(plannedNamesOf(plan, 'savedFilters.bundle'));
    expect(first.bundleKeys).not.toBe(first.reservedNames);
  });

  it.each([
    ['without a name', { scope: 'reports' }],
    ['with a blank name', { name: '  ', scope: 'reports' }],
    ['without a scope', { name: 'Phishing' }],
    ['with a name that is not a string', { name: 12, scope: 'reports' }],
  ])('names a configuration %s by its bundle id, the module refuses it', async (_name, config) => {
    vi.mocked(importSavedFilter).mockResolvedValue({ status: 'failed', code: 'invalid', reason: 'name: Invalid input', exists: false });
    expect(await family.importer!.compute(context, user, item(config), plan, ConfigImportMode.Overwrite))
      .toMatchObject({ status: 'failed', label: BUNDLE_ID, reason: 'name: Invalid input' });
  });

  it('applies without a dry run, reports a status that differs from the computed one, and throws on a failure', async () => {
    vi.mocked(importSavedFilter).mockResolvedValueOnce({ status: 'created', exists: false });
    expect(await family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    expect(importSavedFilter).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite, targets: new Map() });
    expect(vi.mocked(importSavedFilter).mock.calls[0][3]).not.toHaveProperty('dryRun');
    vi.mocked(importSavedFilter).mockResolvedValueOnce({ status: 'skipped', code: 'unchanged', reason: 'Already up to date', exists: true });
    expect(await family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan))
      .toEqual({ status: 'skipped', reason: 'Already up to date' });
    vi.mocked(importSavedFilter).mockResolvedValueOnce({ status: 'failed', code: 'ambiguous', reason: 'Several saved filters have this name', exists: true });
    await expect(family.importer!.apply(context, user, item(), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan))
      .rejects.toThrow('Several saved filters have this name');
  });
});
