import { describe, expect, it } from 'vitest';
import {
  buildConfigPresetItemsFilter,
  buildConfigPresetSelections,
  clearConfigPresetTypeSelection,
  ConfigPresetSelection,
  countConfigPresetCheckedItems,
  countConfigPresetItems,
  getConfigPresetCheckboxState,
  getConfigPresetForcedItems,
  getConfigPresetRequiredBy,
  groupConfigPresetTypes,
  isConfigPresetItemSelected,
  isSingletonConfigPresetType,
  selectAllConfigPresetItems,
  toggleConfigPresetItem,
  toggleConfigPresetTypes,
} from './configPresetSelection';

const platformSettings = { key: 'platformSettings', label: 'Platform settings' };
const dataModel = { key: 'dataModel', label: 'Data model' };
const singleton = (key: string, group = platformSettings, dependsOn: { type: string; key: string }[] = []) => ({
  key,
  group,
  items: [{ key, dependsOn }],
  itemsPageInfo: { globalCount: 1 },
});
// The platform configuration depends on the custom default theme
const platform = singleton('platform', platformSettings, [{ type: 'branding', key: 'theme-default' }]);
const hiddenEntityTypes = singleton('hiddenEntityTypes', dataModel);
// 40 themes, the first page holds 3 items
const branding = {
  key: 'branding',
  group: platformSettings,
  items: [{ key: 'theme-0', dependsOn: [] }, { key: 'theme-1', dependsOn: [] }, { key: 'theme-default', dependsOn: [] }],
  itemsPageInfo: { globalCount: 40 },
};
const messages = { key: 'messages', group: platformSettings, items: [{ key: 'banner', dependsOn: [] }, { key: 'login', dependsOn: [] }], itemsPageInfo: { globalCount: 2 } };
const types = [platform, hiddenEntityTypes, branding, messages];
const NO_FORCED = {};

describe('configPresetSelection', () => {
  it('groups the types by export group, in their order', () => {
    expect(groupConfigPresetTypes(types)).toEqual([
      { key: 'platformSettings', label: 'Platform settings', types: [platform, branding, messages] },
      { key: 'dataModel', label: 'Data model', types: [hiddenEntityTypes] },
    ]);
  });

  it('recognizes a singleton type: one item with the key of the type', () => {
    expect(isSingletonConfigPresetType(platform)).toBe(true);
    expect(isSingletonConfigPresetType(branding)).toBe(false);
    expect(isSingletonConfigPresetType({ key: 'branding', items: [{ key: 'theme-1' }] })).toBe(false);
    expect(isSingletonConfigPresetType({ key: 'empty', items: [] })).toBe(false);
  });

  it('selects every item of every type, including the items not loaded yet', () => {
    const all = selectAllConfigPresetItems(types);
    expect(all.branding).toEqual({ mode: 'all', ids: [] });
    expect(isConfigPresetItemSelected(all, 'branding', 'theme-39')).toBe(true);
    expect(countConfigPresetCheckedItems(types, all, NO_FORCED)).toBe(44);
    expect(countConfigPresetItems(types)).toBe(44);
  });

  it('checks or unchecks one item, as an exception of all or as a member of some', () => {
    const allButOne = toggleConfigPresetItem(selectAllConfigPresetItems(types), 'branding', 'theme-1', false);
    expect(allButOne.branding).toEqual({ mode: 'all', ids: ['theme-1'] });
    expect(isConfigPresetItemSelected(allButOne, 'branding', 'theme-1')).toBe(false);
    expect(toggleConfigPresetItem(allButOne, 'branding', 'theme-1', true).branding).toEqual({ mode: 'all', ids: [] });
    const one = toggleConfigPresetItem({}, 'branding', 'theme-1', true);
    expect(one.branding).toEqual({ mode: 'some', ids: ['theme-1'] });
    // No duplicates
    expect(toggleConfigPresetItem(one, 'branding', 'theme-1', true).branding).toEqual({ mode: 'some', ids: ['theme-1'] });
    expect(toggleConfigPresetItem(one, 'branding', 'theme-1', false).branding).toEqual({ mode: 'some', ids: [] });
  });

  it('switches a whole type to all or none, clearing its exceptions', () => {
    const allButOne = toggleConfigPresetItem(selectAllConfigPresetItems(types), 'branding', 'theme-1', false);
    expect(toggleConfigPresetTypes(allButOne, [branding], false).branding).toEqual({ mode: 'some', ids: [] });
    expect(toggleConfigPresetTypes(allButOne, [branding], true).branding).toEqual({ mode: 'all', ids: [] });
    expect(clearConfigPresetTypeSelection(allButOne, 'branding').branding).toEqual({ mode: 'some', ids: [] });
  });

  it('computes the checkbox state of a type or a group from its counts', () => {
    const all = selectAllConfigPresetItems(types);
    expect(getConfigPresetCheckboxState([branding], {}, NO_FORCED)).toBe(false);
    expect(getConfigPresetCheckboxState([branding], all, NO_FORCED)).toBe(true);
    expect(getConfigPresetCheckboxState([branding], toggleConfigPresetItem(all, 'branding', 'theme-1', false), NO_FORCED)).toBe('indeterminate');
    expect(getConfigPresetCheckboxState([platform, messages], toggleConfigPresetTypes(all, [messages], false), NO_FORCED)).toBe('indeterminate');
  });

  it('forces the items a selected item depends on, which count as checked and cannot be excluded', () => {
    const selection: ConfigPresetSelection = { platform: { mode: 'all', ids: [] }, branding: { mode: 'all', ids: ['theme-default', 'theme-1'] } };
    const forced = getConfigPresetForcedItems(types, selection);
    expect(forced).toEqual({ branding: ['theme-default'] });
    expect(countConfigPresetCheckedItems([branding], selection, forced)).toBe(39);
    expect(countConfigPresetCheckedItems([branding], { branding: { mode: 'some', ids: ['theme-1'] } }, forced)).toBe(2);
    // Without the platform configuration, nothing is forced
    expect(getConfigPresetForcedItems(types, toggleConfigPresetItem(selection, 'platform', 'platform', false))).toEqual({});
    expect(getConfigPresetForcedItems(types, toggleConfigPresetTypes(selection, [platform], false))).toEqual({});
  });

  it('builds the items query filters of the sub-view from the selection and the forced items', () => {
    const forced = { branding: ['theme-default'] };
    const allBut: ConfigPresetSelection = { branding: { mode: 'all', ids: ['theme-1', 'theme-default'] } };
    expect(buildConfigPresetItemsFilter(allBut, forced, 'branding', 'all')).toEqual({});
    expect(buildConfigPresetItemsFilter(allBut, forced, 'branding', 'selected')).toEqual({ excludedIds: ['theme-1'] });
    expect(buildConfigPresetItemsFilter(allBut, forced, 'branding', 'excluded')).toEqual({ ids: ['theme-1'] });
    const some: ConfigPresetSelection = { branding: { mode: 'some', ids: ['theme-1'] } };
    expect(buildConfigPresetItemsFilter(some, forced, 'branding', 'selected')).toEqual({ ids: ['theme-1', 'theme-default'] });
    expect(buildConfigPresetItemsFilter(some, forced, 'branding', 'excluded')).toEqual({ excludedIds: ['theme-1', 'theme-default'] });
  });

  it('builds the mutation selections in type order: all with its exclusions, an explicit list, nothing for empty types', () => {
    const selection: ConfigPresetSelection = {
      branding: { mode: 'all', ids: ['theme-1'] },
      platform: { mode: 'all', ids: [] },
      messages: { mode: 'some', ids: [] },
      hiddenEntityTypes: { mode: 'some', ids: ['hiddenEntityTypes'] },
    };
    expect(buildConfigPresetSelections(types, selection)).toEqual([
      { type: 'platform', items: null },
      { type: 'hiddenEntityTypes', items: ['hiddenEntityTypes'] },
      { type: 'branding', items: null, excluded_items: ['theme-1'] },
    ]);
    // A singleton unchecked as an item: all mode with its only item excluded
    expect(buildConfigPresetSelections([platform], toggleConfigPresetItem(selection, 'platform', 'platform', false))).toEqual([]);
    expect(buildConfigPresetSelections(types, {})).toEqual([]);
  });

  it('never sends a locked type, whatever the selection and its count say', () => {
    const locked = { key: 'whitemark', itemsPageInfo: { globalCount: 1 }, lockedByEnterpriseEdition: true };
    const selection: ConfigPresetSelection = { whitemark: { mode: 'all', ids: [] }, platform: { mode: 'all', ids: [] } };
    expect(buildConfigPresetSelections([platform, locked], selection)).toEqual([{ type: 'platform', items: null }]);
    expect(buildConfigPresetSelections([platform, { ...locked, lockedByEnterpriseEdition: false }], selection)).toEqual([
      { type: 'platform', items: null },
      { type: 'whitemark', items: null },
    ]);
  });

  it('adds the import mode of the items of a type to its selection, and only the types that have one', () => {
    const selection: ConfigPresetSelection = {
      platform: { mode: 'all', ids: [] },
      hiddenEntityTypes: { mode: 'some', ids: ['hiddenEntityTypes'] },
      branding: { mode: 'all', ids: ['theme-1'] },
    };
    const modes = { 'branding/theme-0': 'COPY', 'branding/theme-default': 'COPY', 'hiddenEntityTypes/hiddenEntityTypes': 'COPY' } as const;
    expect(buildConfigPresetSelections(types, selection, modes)).toEqual([
      { type: 'platform', items: null },
      { type: 'hiddenEntityTypes', items: ['hiddenEntityTypes'], item_modes: [{ key: 'hiddenEntityTypes', mode: 'COPY' }] },
      { type: 'branding', items: null, excluded_items: ['theme-1'], item_modes: [{ key: 'theme-0', mode: 'COPY' }, { key: 'theme-default', mode: 'COPY' }] },
    ]);
    // A type that has no selected item is not sent, the modes with it
    expect(buildConfigPresetSelections(types, { platform: { mode: 'some', ids: [] } }, { 'platform/platform': 'COPY' })).toEqual([]);
  });

  it('keeps the mode of a forced item when nothing of its type is selected, and only the one of a forced item', () => {
    const selection: ConfigPresetSelection = { platform: { mode: 'all', ids: [] }, branding: { mode: 'some', ids: [] } };
    const forced = getConfigPresetForcedItems(types, selection);
    const modes = { 'branding/theme-default': 'COPY', 'branding/theme-0': 'COPY' } as const;
    expect(buildConfigPresetSelections(types, selection, modes, forced)).toEqual([
      { type: 'platform', items: null },
      { type: 'branding', items: [], item_modes: [{ key: 'theme-default', mode: 'COPY' }] },
    ]);
    // Every item of the type excluded, the forced one still imported with its mode
    const excluded: ConfigPresetSelection = { platform: { mode: 'all', ids: [] }, branding: { mode: 'all', ids: ['theme-0', 'theme-1', 'theme-default'] } };
    const smallBranding = { ...branding, itemsPageInfo: { globalCount: 3 } };
    expect(buildConfigPresetSelections([platform, smallBranding], excluded, modes, forced)).toEqual([
      { type: 'platform', items: null },
      { type: 'branding', items: [], item_modes: [{ key: 'theme-default', mode: 'COPY' }] },
    ]);
    // The platform is no longer selected: its theme is not forced, nothing is sent
    expect(buildConfigPresetSelections(types, { branding: { mode: 'some', ids: [] } }, modes, {})).toEqual([]);
    // A forced item that overwrites has no mode: nothing to send
    expect(buildConfigPresetSelections(types, selection, {}, forced)).toEqual([{ type: 'platform', items: null }]);
  });
});

describe('A selection of thousands of items', () => {
  const keys = Array.from({ length: 5000 }, (_, index) => `label--${index}`);

  it('finds an item in a long list of ids, in both modes, and follows a toggle', () => {
    const some: ConfigPresetSelection = { labels: { mode: 'some', ids: keys } };
    expect(isConfigPresetItemSelected(some, 'labels', 'label--4999')).toBe(true);
    expect(isConfigPresetItemSelected(some, 'labels', 'other')).toBe(false);
    const excluded: ConfigPresetSelection = { labels: { mode: 'all', ids: keys } };
    expect(isConfigPresetItemSelected(excluded, 'labels', 'label--0')).toBe(false);
    expect(isConfigPresetItemSelected(excluded, 'labels', 'other')).toBe(true);
    // A toggle makes a new list: the answer follows it, and the list it came from is left as it was
    const toggled = toggleConfigPresetItem(some, 'labels', 'label--0', false);
    expect(isConfigPresetItemSelected(toggled, 'labels', 'label--0')).toBe(false);
    expect(isConfigPresetItemSelected(some, 'labels', 'label--0')).toBe(true);
    expect(toggled.labels.ids).toHaveLength(4999);
  });

  it('lists the forced items of a type once for each dependent, without changing the order', () => {
    const types = [{
      key: 'groups',
      itemsPageInfo: { globalCount: 3 },
      items: ['a', 'b', 'c'].map((key) => ({ key, dependsOn: [{ type: 'roles', key: 'role-1' }, { type: 'roles', key: `role-${key}` }] })),
    }];
    const selection: ConfigPresetSelection = { groups: { mode: 'some', ids: ['a', 'c'] } };
    expect(getConfigPresetForcedItems(types, selection)).toEqual({ roles: ['role-1', 'role-a', 'role-1', 'role-c'] });
  });

  it('lists the selected items that require each forced item', () => {
    const notifiers = ['a', 'b', 'c'].map((key) => ({ key, label: `Notifier ${key}`, translatable: false, dependsOn: [{ type: 'groups', key: 'group-1' }] }));
    const selection: ConfigPresetSelection = { notifiers: { mode: 'some', ids: ['a', 'c'] } };
    expect(getConfigPresetRequiredBy([{ key: 'notifiers', items: notifiers }], selection)).toEqual({ groups: { 'group-1': [notifiers[0], notifiers[2]] } });
    expect(getConfigPresetRequiredBy([{ key: 'notifiers', items: notifiers }], {})).toEqual({});
  });
});
