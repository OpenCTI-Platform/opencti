import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import type { AuthContext, AuthUser } from '../../../types/user';
import { findAllEntitySettings } from '../../entitySetting/entitySetting-domain';
import { exportOverviewLayout } from '../../entitySetting/entitySetting-export';
import { importOverviewLayout } from '../../entitySetting/entitySetting-import';
import { isOverviewLayoutCustomized } from '../../entitySetting/entitySetting-utils';
import type { BasicStoreEntityEntitySetting } from '../../entitySetting/entitySetting-types';
import { schemaOverviewLayoutCustomization } from '../../../schema/schema-overviewLayoutCustomization';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import type { ConfigPresetComputedItem, ConfigPresetImporter } from '../import/configPreset-import-types';
import { customizationGroup, matchesListArgs, pageConfigPresetItems, toAppliedStatus, toComputedItem } from './common-configPreset-registry';

export const OVERVIEW_LAYOUTS_FAMILY_ID = 'overviewLayouts';

const toOverviewLayoutItem = (entitySetting: BasicStoreEntityEntitySetting): ConfigPresetItemDefinition => ({
  id: entitySetting.target_type,
  label: entitySetting.target_type,
  translatable: false,
  exporter: async () => exportOverviewLayout(entitySetting),
});

// Every entity type that has an overview, in a stable order
const findOverviewLayoutSettings = async (context: AuthContext, user: AuthUser) => {
  const entitySettings = await findAllEntitySettings(context, user);
  return entitySettings
    .filter(({ target_type: type }) => (schemaOverviewLayoutCustomization.get(type) ?? []).length > 0)
    .sort((a, b) => a.target_type.localeCompare(b.target_type));
};

const overviewLayoutsImporter: ConfigPresetImporter = {
  compute: async (context, user, item, _plan, mode): Promise<ConfigPresetComputedItem> => {
    const { target_type: targetType } = item.configuration;
    const label = { label: item.id, translatable: false };
    if (typeof targetType === 'string' && targetType.trim() && targetType.trim() !== item.id) {
      return { ...label, exists: false, conflict: false, status: 'failed', reason: 'The id of the item is not its entity type' };
    }
    const result = await importOverviewLayout(context, user, item.configuration, { mode, dryRun: true });
    const widgets = result.configuration?.overview_layout_customization ?? [];
    return toComputedItem(label, result, result.configuration ? [{ key: 'overview_layout_customization', value: widgets.map(({ key, width }) => `${key} (${width})`).join(', ') }] : []);
  },
  apply: async (context, user, item, computed, mode) => {
    return toAppliedStatus(await importOverviewLayout(context, user, item.configuration, { mode }), computed);
  },
};

// The listing and the export of every item hold the customized layouts only; an item asked by its entity type (the export of the
// Overview layout tab) is the layout of the type even when it is the default one: imported, it resets a customized layout.
export const overviewLayoutsFamily: ConfigPresetFamilyDefinition = {
  id: OVERVIEW_LAYOUTS_FAMILY_ID,
  label: 'Overview layouts',
  description: 'Widgets, order and width of the overview of the entity types',
  group: customizationGroup,
  directory: 'customization/overview_layout',
  scopeKey: 'target_type',
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  importer: overviewLayoutsImporter,
  listItems: async (context, user, args) => {
    const customized = (await findOverviewLayoutSettings(context, user)).filter(isOverviewLayoutCustomized).map(toOverviewLayoutItem);
    return pageConfigPresetItems(customized.filter((item) => matchesListArgs(item, args)), args);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    const settings = await findOverviewLayoutSettings(context, user);
    const candidates = ids ? settings : settings.filter(isOverviewLayoutCustomized);
    return candidates.map(toOverviewLayoutItem).filter((item) => matchesListArgs(item, { ids, excludedIds }));
  },
};
