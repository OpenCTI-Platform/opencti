import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/user/role-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/user/role-import')>()),
  importRole: vi.fn(),
}));
vi.mock('../../../../../src/modules/user/group-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/user/group-import')>()),
  importGroup: vi.fn(),
}));

import { importRole, roleStandardId } from '../../../../../src/modules/user/role-import';
import { groupStandardId, importGroup } from '../../../../../src/modules/user/group-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { configPresetTargets, type ConfigPresetBundleItem, type ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;

const importerOf = (type: string) => CONFIG_PRESET_FAMILIES.find((family) => family.id === type)!.importer!;
const roleItem: ConfigPresetBundleItem = { type: 'roles', id: roleStandardId('Analyst'), path: 'analyst.json', configuration: { name: 'Analyst' } };
const groupItem: ConfigPresetBundleItem = { type: 'groups', id: groupStandardId('SOC'), path: 'soc.json', configuration: { name: 'SOC' } };
const copyId = roleStandardId('Analyst (1)');

const newPlan = (): ConfigPresetImportPlan => ({ created: new Set(), roleSensitiveRights: new Map(), targets: new Map() });

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(importGroup).mockResolvedValue({ status: 'created', exists: false });
});

describe('A role imported as COPY and a group of the same import that depends on it', () => {
  it('records the copy in the plan, with its rights, under the bundle id of the role', async () => {
    vi.mocked(importRole).mockResolvedValue({ status: 'created', exists: true, targetId: copyId, grantsSensitiveRights: false });
    const plan = newPlan();
    await importerOf('roles').compute(context, user, roleItem, plan, ConfigImportMode.Copy);
    expect(plan.targets).toEqual(new Map([[`roles/${roleItem.id}`, copyId]]));
    expect(configPresetTargets(plan, 'roles')).toEqual(new Map([[roleItem.id, copyId]]));
    expect(plan.roleSensitiveRights).toEqual(new Map([[copyId, false]]));
  });

  it('gives the group the copy, in the preview and when the import writes it', async () => {
    const plan = newPlan();
    plan.targets!.set(`roles/${roleItem.id}`, copyId);
    plan.roleSensitiveRights!.set(copyId, false);
    const roleTargets = new Map([[roleItem.id, copyId]]);
    const computed = await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Overwrite);
    expect(importGroup).toHaveBeenCalledWith(context, user, groupItem.configuration, expect.objectContaining({
      dryRun: true,
      roleTargets,
      plannedRoles: new Map([[copyId, { grantsSensitiveRights: false }]]),
    }));
    await importerOf('groups').apply(context, user, groupItem, computed, ConfigImportMode.Overwrite, plan);
    expect(importGroup).toHaveBeenLastCalledWith(context, user, groupItem.configuration, { mode: ConfigImportMode.Overwrite, roleTargets });
  });

  it('records the role the import writes, when another role took the previewed name of the copy since', async () => {
    const written = roleStandardId('Analyst (2)');
    vi.mocked(importRole).mockResolvedValue({ status: 'created', exists: true, targetId: written, grantsSensitiveRights: false });
    const plan = newPlan();
    plan.targets!.set(`roles/${roleItem.id}`, copyId);
    const computed = { label: 'Analyst', translatable: false, exists: true, conflict: true, status: 'created' as const };
    await importerOf('roles').apply(context, user, roleItem, computed, ConfigImportMode.Copy, plan);
    expect(configPresetTargets(plan, 'roles')).toEqual(new Map([[roleItem.id, written]]));
  });

  it('records that a role that fails is not written, whatever its mode, so that its groups fail with it', async () => {
    vi.mocked(importRole).mockResolvedValue({ status: 'failed', code: 'name_conflict', reason: 'Role name already exists', exists: true });
    await Promise.all([ConfigImportMode.Copy, ConfigImportMode.Overwrite].map(async (mode) => {
      const plan = newPlan();
      await importerOf('roles').compute(context, user, roleItem, plan, mode);
      expect(configPresetTargets(plan, 'roles')).toEqual(new Map([[roleItem.id, null]]));
    }));
  });

  it('records that a role whose bundle id is not the standard id of its name is not written, so that its groups never get the local role', async () => {
    const plan = newPlan();
    const mismatched = { ...roleItem, configuration: { name: 'Another role' } };
    const computed = await importerOf('roles').compute(context, user, mismatched, plan, ConfigImportMode.Overwrite);
    expect(computed).toMatchObject({ status: 'failed', reason: 'The standard id of the role does not match its name' });
    expect(importRole).not.toHaveBeenCalled();
    expect(configPresetTargets(plan, 'roles')).toEqual(new Map([[roleItem.id, null]]));
  });
});

describe('A group imported as COPY and a workflow of the same import that refers to it', () => {
  const groupCopyId = groupStandardId('SOC (1)');

  it('records the copy in the plan, in the preview and when the import writes it', async () => {
    vi.mocked(importGroup).mockResolvedValue({ status: 'created', exists: true, targetId: groupCopyId });
    const plan = newPlan();
    const computed = await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Copy);
    expect(configPresetTargets(plan, 'groups')).toEqual(new Map([[groupItem.id, groupCopyId]]));
    const written = groupStandardId('SOC (2)');
    vi.mocked(importGroup).mockResolvedValue({ status: 'created', exists: true, targetId: written });
    await importerOf('groups').apply(context, user, groupItem, computed, ConfigImportMode.Copy, plan);
    expect(configPresetTargets(plan, 'groups')).toEqual(new Map([[groupItem.id, written]]));
  });

  it('records the name the preview writes the copy under', async () => {
    vi.mocked(importGroup).mockResolvedValue({ status: 'created', exists: true, targetId: groupCopyId, targetName: 'SOC (1)' });
    const plan = { ...newPlan(), groupNames: new Map<string, string>() };
    await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Copy);
    expect(plan.groupNames).toEqual(new Map([[groupCopyId, 'SOC (1)']]));
  });

  it('records that a group that fails is not written, so that its workflows fail with it', async () => {
    vi.mocked(importGroup).mockResolvedValue({ status: 'failed', code: 'name_conflict', reason: 'Group name already exists', exists: true });
    const plan = newPlan();
    await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Copy);
    expect(configPresetTargets(plan, 'groups')).toEqual(new Map([[groupItem.id, null]]));
  });
});

describe('A group that becomes the default group of the ingestion users', () => {
  it.each([
    ['records it for the connectors of the same import', { status: 'created', exists: false, configuration: { auto_integration_assignation: ['global'] } }, true],
    ['records nothing for a group that is not the default one', { status: 'created', exists: false, configuration: { auto_integration_assignation: [] } }, undefined],
    ['records nothing for a group that fails', { status: 'failed', exists: false, configuration: { auto_integration_assignation: ['global'] } }, undefined],
  ])('%s', async (_, result, planned) => {
    vi.mocked(importGroup).mockResolvedValue(result as never);
    const plan = newPlan();
    await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Overwrite);
    expect(plan.ingestionGroupPlanned).toBe(planned);
  });
});

describe('A group of the import, as a target of the other items', () => {
  it('records the standard id it is written under on compute, and null when it fails', async () => {
    const plan = newPlan();
    vi.mocked(importGroup).mockResolvedValue({ status: 'overwritten', exists: true, targetId: groupItem.id });
    await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Overwrite);
    expect(plan.targets).toEqual(new Map([[`groups/${groupItem.id}`, groupItem.id]]));
    vi.mocked(importGroup).mockResolvedValue({ status: 'failed', code: 'invalid', reason: 'nope', exists: false, targetId: groupItem.id });
    await importerOf('groups').compute(context, user, groupItem, plan, ConfigImportMode.Overwrite);
    expect(plan.targets).toEqual(new Map([[`groups/${groupItem.id}`, null]]));
  });

  it('records the copy the import writes on apply', async () => {
    const plan = newPlan();
    const copy = groupStandardId('SOC (1)');
    vi.mocked(importGroup).mockResolvedValue({ status: 'created', exists: true, targetId: copy });
    const computed = { label: 'SOC', translatable: false, exists: true, conflict: true, status: 'created' as const };
    await importerOf('groups').apply(context, user, groupItem, computed, ConfigImportMode.Copy, plan);
    expect(configPresetTargets(plan, 'groups')).toEqual(new Map([[groupItem.id, copy]]));
  });
});
