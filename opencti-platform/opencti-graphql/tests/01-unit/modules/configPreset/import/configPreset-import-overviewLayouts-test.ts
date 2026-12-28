import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/entitySetting/entitySetting-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/entitySetting/entitySetting-domain')>()),
  findAllEntitySettings: vi.fn(),
}));
vi.mock('../../../../../src/modules/entitySetting/entitySetting-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/entitySetting/entitySetting-import')>()),
  importOverviewLayout: vi.fn(),
}));

import { findAllEntitySettings } from '../../../../../src/modules/entitySetting/entitySetting-domain';
import { importOverviewLayout } from '../../../../../src/modules/entitySetting/entitySetting-import';
import { schemaOverviewLayoutCustomization } from '../../../../../src/schema/schema-overviewLayoutCustomization';
import { CONFIG_PRESET_FAMILIES, configPresetItemFilePath, exportConfigPresetItem } from '../../../../../src/modules/configPreset/configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const family = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'overviewLayouts')!;
const plan: ConfigPresetImportPlan = { created: new Set() };
const computed = {} as ConfigPresetComputedItem;

const DEFAULT_LAYOUT = [{ key: 'details', width: 6, label: 'Entity details' }, { key: 'notes', width: 12, label: 'Notes' }];
const CUSTOM_LAYOUT = [{ key: 'notes', width: 12, label: 'Notes' }, { key: 'details', width: 12, label: 'Entity details' }];
const TYPES = ['Overview-Zeta', 'Overview-Alpha', 'Overview-Default'];
const previousDefaults = TYPES.map((type) => schemaOverviewLayoutCustomization.get(type));
TYPES.forEach((type) => schemaOverviewLayoutCustomization.set(type, DEFAULT_LAYOUT));

const entitySettings = [
  { id: 'zeta-id', target_type: 'Overview-Zeta', overview_layout_customization: CUSTOM_LAYOUT },
  { id: 'without-layout-id', target_type: 'Overview-Without-Layout', overview_layout_customization: CUSTOM_LAYOUT },
  { id: 'default-id', target_type: 'Overview-Default' },
  { id: 'alpha-id', target_type: 'Overview-Alpha', overview_layout_customization: CUSTOM_LAYOUT },
];

const item = (configuration: Record<string, unknown>, id = 'Overview-Alpha'): ConfigPresetBundleItem => ({ type: 'overviewLayouts', id, path: `${id}.json`, configuration });

beforeEach(() => {
  vi.mocked(importOverviewLayout).mockReset();
  vi.mocked(findAllEntitySettings).mockResolvedValue(entitySettings as never);
});

afterAll(() => {
  TYPES.forEach((type, index) => {
    const previous = previousDefaults[index];
    if (previous) {
      schemaOverviewLayoutCustomization.set(type, previous);
    } else {
      schemaOverviewLayoutCustomization.delete(type);
    }
  });
});

describe('Overview layouts family', () => {
  it('is a customization family, imported by overwrite only, scoped by entity type', () => {
    expect(family).toMatchObject({ label: 'Overview layouts', directory: 'customization/overview_layout', scopeKey: 'target_type', group: { id: 'customization' } });
    expect(family.importer).toBeDefined();
    expect(family.importModes).toBeUndefined();
  });

  it('lists the customized layouts only, by entity type', async () => {
    const page = await family.listItems(context, user, {});
    expect(page.edges.map(({ node }) => node.id)).toEqual(['Overview-Alpha', 'Overview-Zeta']);
    expect(page.edges[0].node).toMatchObject({ label: 'Overview-Alpha', translatable: false });
    expect((await family.resolveItems(context, user, null, ['Overview-Zeta'])).map(({ id }) => id)).toEqual(['Overview-Alpha']);
  });

  it('resolves a layout asked by its entity type even when it is the default one', async () => {
    expect((await family.resolveItems(context, user, ['Overview-Default', 'Overview-Without-Layout'], [])).map(({ id }) => id)).toEqual(['Overview-Default']);
  });

  it('writes one file per entity type, with the keys and widths of the layout', async () => {
    const [defaultItem] = await family.resolveItems(context, user, ['Overview-Default'], []);
    expect(configPresetItemFilePath(family, defaultItem)).toBe('customization/overview_layout/Overview-Default.json');
    expect(await exportConfigPresetItem(context, user, family, defaultItem)).toMatchObject({
      type: 'customization.overviewLayouts',
      id: 'Overview-Default',
      configuration: { target_type: 'Overview-Default', overview_layout_customization: [{ key: 'details', width: 6 }, { key: 'notes', width: 12 }] },
    });
  });

  it('computes the item with a dry run of the module, and previews its widgets', async () => {
    const configuration = { target_type: 'Overview-Alpha', overview_layout_customization: [{ key: 'notes', width: 12 as const }] };
    vi.mocked(importOverviewLayout).mockResolvedValue({ status: 'overwritten', exists: true, configuration });
    const result = await family.importer!.compute(context, user, item(configuration), plan, ConfigImportMode.Overwrite);
    expect(importOverviewLayout).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Overwrite, dryRun: true });
    expect(result).toMatchObject({ label: 'Overview-Alpha', translatable: false, status: 'overwritten', exists: true, fields: [{ key: 'overview_layout_customization', value: 'notes (12)' }] });
  });

  it('fails an item whose id is not its entity type, without asking the module', async () => {
    const result = await family.importer!.compute(context, user, item({ target_type: 'Overview-Zeta', overview_layout_customization: [] }), plan, ConfigImportMode.Overwrite);
    expect(result).toMatchObject({ status: 'failed', reason: 'The id of the item is not its entity type' });
    expect(importOverviewLayout).not.toHaveBeenCalled();
  });

  it('applies through the module, reports a status that differs from the computed one, and throws on a failure', async () => {
    vi.mocked(importOverviewLayout).mockResolvedValueOnce({ status: 'overwritten', exists: true });
    expect(await family.importer!.apply(context, user, item({}), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    vi.mocked(importOverviewLayout).mockResolvedValueOnce({ status: 'skipped', code: 'unchanged', exists: true });
    expect(await family.importer!.apply(context, user, item({}), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan)).toBe('skipped');
    vi.mocked(importOverviewLayout).mockResolvedValueOnce({ status: 'failed', code: 'unknown_type', reason: 'Entity type without overview layout: X', exists: false });
    await expect(family.importer!.apply(context, user, item({}), computed, ConfigImportMode.Overwrite, plan)).rejects.toThrow('Entity type without overview layout: X');
  });
});
