import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/notifier/notifier-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/notifier/notifier-import')>()),
  importNotifier: vi.fn(),
}));

import { importNotifier } from '../../../../../src/modules/notifier/notifier-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { plannedNamesOf } from '../../../../../src/modules/configPreset/registry/common-configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';
import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../../../src/config/conf';
import { NOTIFIER_CONNECTOR_EMAIL } from '../../../../../src/modules/notifier/notifier-statics';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'notifiers')!;
const BUNDLE_ID = 'notifier--3f1e2d4c-5b6a-4978-8c9d-0e1f2a3b4c5d';
const configuration = {
  name: 'Email to SOC',
  description: '',
  notifier_connector_id: NOTIFIER_CONNECTOR_EMAIL,
  notifier_configuration: { title: 'Alert', template: 'Hello' },
  authorized_members: [],
};
const item = (config: Record<string, unknown> = configuration): ConfigPresetBundleItem => ({
  type: 'customization.notifiers',
  id: BUNDLE_ID,
  path: `customization/notifiers/${BUNDLE_ID}.json`,
  configuration: config,
});
const computed = {} as ConfigPresetComputedItem;
const urlCredential = { key: 'url', description: 'URL of the webhook', required: true, stored: false, secret: true, type: 'string' };
let plan: ConfigPresetImportPlan;

beforeEach(() => {
  vi.resetAllMocks();
  plan = { created: new Set() };
});

describe('Notifiers import (registry)', () => {
  it('is importable, behind the feature flag, with the choice between overwriting and adding a copy', () => {
    expect(family.importer).toBeDefined();
    expect(family.importModes).toEqual([ConfigImportMode.Overwrite, ConfigImportMode.Copy]);
    expect(family.directory).toBe('customization/notifiers');
    expect(family.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  it('computes with a dry run of the module, with the names, the planned ids, the targets and the credentials of the plan', async () => {
    plan.created.add('labels/label--11111111-1111-4111-8111-111111111111');
    plan.targets = new Map([['groups/group--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'], ['groups/group--cccccccc-cccc-4ccc-8ccc-cccccccccccc', null]]);
    plan.credentials = new Map([[`notifiers/${BUNDLE_ID}`, { url: 'https://hooks.example.com/x' }]]);
    vi.mocked(importNotifier).mockResolvedValue({ status: 'created', exists: false });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite);
    expect(importNotifier).toHaveBeenCalledWith(context, user, configuration, {
      mode: ConfigImportMode.Overwrite,
      dryRun: true,
      reservedNames: plannedNamesOf(plan, 'notifiers'),
      plannedIds: new Set(['label--11111111-1111-4111-8111-111111111111', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']),
      targets: new Map([['group--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'], ['group--cccccccc-cccc-4ccc-8ccc-cccccccccccc', null]]),
      credentials: { url: 'https://hooks.example.com/x' },
    });
    expect(result).toMatchObject({ label: 'Email to SOC', translatable: false, status: 'created', exists: false, conflict: false });
  });

  it('shares the same set of reserved names between the items of the plan', async () => {
    vi.mocked(importNotifier).mockResolvedValue({ status: 'created', exists: true, reason: 'Added as "Email to SOC (1)"' });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Copy);
    await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Copy);
    expect(vi.mocked(importNotifier).mock.calls[1][3].reservedNames).toBe(vi.mocked(importNotifier).mock.calls[0][3].reservedNames);
    expect(vi.mocked(importNotifier).mock.calls[0][3].reservedNames).toBe(plannedNamesOf(plan, 'notifiers'));
    expect(result).toMatchObject({ status: 'created', exists: true, conflict: true, reason: 'Added as "Email to SOC (1)"' });
  });

  it('forwards the credentials the module asks', async () => {
    vi.mocked(importNotifier).mockResolvedValue({ status: 'failed', code: 'credentials_required', reason: 'Configuration to provide: url', exists: false, credentials: [urlCredential] });
    const result = await family.importer!.compute(context, user, item(), plan, ConfigImportMode.Overwrite);
    expect(result).toMatchObject({ status: 'failed', reason: 'Configuration to provide: url', credentials: [urlCredential] });
  });

  it.each([
    ['without a name', { notifier_connector_id: NOTIFIER_CONNECTOR_EMAIL }],
    ['with a blank name', { name: '  ' }],
    ['with a name that is not a string', { name: 12 }],
  ])('names a configuration %s by its bundle id, the module refuses it', async (_name, config) => {
    vi.mocked(importNotifier).mockResolvedValue({ status: 'failed', code: 'invalid', reason: 'name: Invalid input', exists: false });
    expect(await family.importer!.compute(context, user, item(config), plan, ConfigImportMode.Overwrite))
      .toMatchObject({ status: 'failed', label: BUNDLE_ID, reason: 'name: Invalid input' });
  });

  it('applies without a dry run, with the credentials and the targets of the plan, reports a status that differs from the computed one, and throws on a failure', async () => {
    plan.credentials = new Map([[`notifiers/${BUNDLE_ID}`, { url: 'https://hooks.example.com/x' }]]);
    vi.mocked(importNotifier).mockResolvedValueOnce({ status: 'created', exists: false });
    expect(await family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    expect(importNotifier).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite, targets: new Map(), credentials: { url: 'https://hooks.example.com/x' } });
    expect(vi.mocked(importNotifier).mock.calls[0][3]).not.toHaveProperty('dryRun');
    vi.mocked(importNotifier).mockResolvedValueOnce({ status: 'skipped', code: 'unchanged', reason: 'Already up to date', exists: true });
    expect(await family.importer!.apply(context, user, item(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan))
      .toEqual({ status: 'skipped', reason: 'Already up to date' });
    vi.mocked(importNotifier).mockResolvedValueOnce({ status: 'failed', code: 'ambiguous', reason: 'Several notifiers have this name', exists: true });
    await expect(family.importer!.apply(context, user, item(), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan))
      .rejects.toThrow('Several notifiers have this name');
  });
});
