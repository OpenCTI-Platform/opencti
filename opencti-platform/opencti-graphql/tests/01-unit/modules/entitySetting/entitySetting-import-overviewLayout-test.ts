import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/modules/entitySetting/entitySetting-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/entitySetting/entitySetting-domain')>()),
  findByType: vi.fn(),
  entitySettingEditField: vi.fn(),
}));

import { entitySettingEditField, findByType } from '../../../../src/modules/entitySetting/entitySetting-domain';
import { exportOverviewLayout } from '../../../../src/modules/entitySetting/entitySetting-export';
import { importOverviewLayout } from '../../../../src/modules/entitySetting/entitySetting-import';
import { isOverviewLayoutCustomized } from '../../../../src/modules/entitySetting/entitySetting-utils';
import type { BasicStoreEntityEntitySetting } from '../../../../src/modules/entitySetting/entitySetting-types';
import { schemaOverviewLayoutCustomization } from '../../../../src/schema/schema-overviewLayoutCustomization';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const overwrite = { mode: ConfigImportMode.Overwrite };

const TYPE = 'Overview-Test-Type';
const DEFAULT_LAYOUT = [
  { key: 'details', width: 6, label: 'Entity details' },
  { key: 'basicInformation', width: 6, label: 'Basic information' },
  { key: 'notes', width: 12, label: 'Notes about this entity' },
];
const previousDefault = schemaOverviewLayoutCustomization.get(TYPE);
schemaOverviewLayoutCustomization.set(TYPE, DEFAULT_LAYOUT);

const setting = (layout?: unknown[]) => ({ id: 'setting-id', target_type: TYPE, overview_layout_customization: layout }) as unknown as BasicStoreEntityEntitySetting;
const configuration = (widgets: { key: string; width: number }[], targetType = TYPE) => ({ target_type: targetType, overview_layout_customization: widgets });

beforeEach(() => {
  vi.mocked(findByType).mockReset();
  vi.mocked(entitySettingEditField).mockReset();
  vi.mocked(findByType).mockResolvedValue(setting());
});

afterAll(() => {
  if (previousDefault) {
    schemaOverviewLayoutCustomization.set(TYPE, previousDefault);
  } else {
    schemaOverviewLayoutCustomization.delete(TYPE);
  }
});

describe('Overview layout export', () => {
  it('tells a stored layout that differs from the default one', () => {
    expect(isOverviewLayoutCustomized(setting())).toBe(false);
    expect(isOverviewLayoutCustomized(setting([null]))).toBe(false);
    expect(isOverviewLayoutCustomized(setting(DEFAULT_LAYOUT))).toBe(false);
    expect(isOverviewLayoutCustomized(setting([DEFAULT_LAYOUT[2], DEFAULT_LAYOUT[0], DEFAULT_LAYOUT[1]]))).toBe(true);
    expect(isOverviewLayoutCustomized({ ...setting(DEFAULT_LAYOUT), target_type: 'Unknown-Type' } as BasicStoreEntityEntitySetting)).toBe(false);
  });

  it('exports the effective layout, keys and widths only', () => {
    expect(exportOverviewLayout(setting())).toEqual(configuration([{ key: 'details', width: 6 }, { key: 'basicInformation', width: 6 }, { key: 'notes', width: 12 }]));
    expect(exportOverviewLayout(setting([{ key: 'notes', width: 12, label: 'Notes' }]))).toEqual(configuration([{ key: 'notes', width: 12 }]));
  });
});

describe('importOverviewLayout', () => {
  it('writes the layout with the labels of the platform', async () => {
    const widgets = [{ key: 'notes', width: 6 }, { key: 'details', width: 12 }, { key: 'basicInformation', width: 6 }];
    const result = await importOverviewLayout(context, user, configuration(widgets), overwrite);
    expect(result).toEqual({ status: 'overwritten', exists: true, configuration: configuration(widgets) });
    expect(findByType).toHaveBeenCalledWith(context, user, TYPE);
    expect(entitySettingEditField).toHaveBeenCalledWith(context, user, 'setting-id', [{
      key: 'overview_layout_customization',
      value: [
        { key: 'notes', width: 6, label: 'Notes about this entity' },
        { key: 'details', width: 12, label: 'Entity details' },
        { key: 'basicInformation', width: 6, label: 'Basic information' },
      ],
    }]);
  });

  it('leaves out the widgets the platform does not know and adds the missing ones at their default width', async () => {
    const widgets = [{ key: 'notes', width: 6 }, { key: 'futureWidget', width: 12 }];
    const result = await importOverviewLayout(context, user, configuration(widgets), overwrite);
    expect(result).toMatchObject({
      status: 'overwritten',
      reason: 'Widgets unknown on this platform, left out: futureWidget. Widgets added at their default width: details, basicInformation',
    });
    expect(entitySettingEditField).toHaveBeenCalledWith(context, user, 'setting-id', [{
      key: 'overview_layout_customization',
      value: [
        { key: 'notes', width: 6, label: 'Notes about this entity' },
        { key: 'details', width: 6, label: 'Entity details' },
        { key: 'basicInformation', width: 6, label: 'Basic information' },
      ],
    }]);
  });

  it('resets the customization when the layout is the default one', async () => {
    vi.mocked(findByType).mockResolvedValue(setting([DEFAULT_LAYOUT[2], DEFAULT_LAYOUT[0], DEFAULT_LAYOUT[1]]));
    const widgets = DEFAULT_LAYOUT.map(({ key, width }) => ({ key, width }));
    expect(await importOverviewLayout(context, user, configuration(widgets), overwrite)).toMatchObject({ status: 'overwritten' });
    expect(entitySettingEditField).toHaveBeenCalledWith(context, user, 'setting-id', [{ key: 'overview_layout_customization', value: [null] }]);
  });

  it('skips a layout that is already the one of the platform', async () => {
    const widgets = DEFAULT_LAYOUT.map(({ key, width }) => ({ key, width }));
    expect(await importOverviewLayout(context, user, configuration(widgets), overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });

  it('keeps the adjustments in the reason of a layout that ends up unchanged', async () => {
    const widgets = [...DEFAULT_LAYOUT.slice(0, 2).map(({ key, width }) => ({ key, width })), { key: 'futureWidget', width: 6 }];
    expect(await importOverviewLayout(context, user, configuration(widgets), overwrite)).toMatchObject({
      status: 'skipped',
      code: 'unchanged',
      reason: 'Already up to date. Widgets unknown on this platform, left out: futureWidget. Widgets added at their default width: notes',
    });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });

  it('decides the same on a dry run, and writes nothing', async () => {
    const widgets = [{ key: 'notes', width: 6 }];
    const dry = await importOverviewLayout(context, user, configuration(widgets), { ...overwrite, dryRun: true });
    expect(entitySettingEditField).not.toHaveBeenCalled();
    expect(await importOverviewLayout(context, user, configuration(widgets), overwrite)).toEqual(dry);
  });

  it('skips the item with another mode than overwrite: a layout has no copy', async () => {
    expect(await importOverviewLayout(context, user, configuration([{ key: 'notes', width: 6 }]), { mode: ConfigImportMode.Copy }))
      .toMatchObject({ status: 'skipped', code: 'not_overwrite', exists: true });
    expect(entitySettingEditField).not.toHaveBeenCalled();
  });

  it('fails an entity type without overview on this platform', async () => {
    expect(await importOverviewLayout(context, user, configuration([{ key: 'notes', width: 6 }], 'Unknown-Type'), overwrite))
      .toMatchObject({ status: 'failed', code: 'unknown_type', reason: 'Entity type without overview layout: Unknown-Type', exists: false });
    expect(findByType).not.toHaveBeenCalled();
    vi.mocked(findByType).mockResolvedValue(undefined as never);
    expect(await importOverviewLayout(context, user, configuration([{ key: 'notes', width: 6 }]), overwrite)).toMatchObject({ status: 'failed', code: 'unknown_type' });
  });

  it.each([
    ['an unknown key', { ...configuration([{ key: 'notes', width: 6 }]), other: true }],
    ['a width the layout does not offer', configuration([{ key: 'notes', width: 4 }])],
    ['a widget listed twice', configuration([{ key: 'notes', width: 6 }, { key: 'notes', width: 12 }])],
    ['no widget', configuration([])],
    ['a blank entity type', configuration([{ key: 'notes', width: 6 }], ' ')],
  ])('fails a configuration with %s', async (_, invalid) => {
    expect(await importOverviewLayout(context, user, invalid, overwrite)).toMatchObject({ status: 'failed', code: 'invalid', exists: false });
    expect(findByType).not.toHaveBeenCalled();
  });
});
