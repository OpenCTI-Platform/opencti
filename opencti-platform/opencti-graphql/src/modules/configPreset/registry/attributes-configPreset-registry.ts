import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import { internalFindByIdsMapped } from '../../../database/middleware-loader';
import { ENTITY_TYPE_GROUP } from '../../../schema/internalObject';
import { ENTITY_TYPE_KILL_CHAIN_PHASE } from '../../../schema/stixMetaObject';
import { isInternalId } from '../../../schema/schemaUtils';
import { SYSTEM_USER } from '../../../utils/access';
import type { BasicStoreObject } from '../../../types/store';
import type { AuthContext, AuthUser } from '../../../types/user';
import { findAllEntitySettings } from '../../entitySetting/entitySetting-domain';
import { attributeReferenceIds, exportAttributesConfiguration } from '../../entitySetting/entitySetting-export';
import { importAttributesConfiguration } from '../../entitySetting/entitySetting-import';
import type { BasicStoreEntityEntitySetting } from '../../entitySetting/entitySetting-types';
import { getAttributesConfiguration, getAvailableSettings } from '../../entitySetting/entitySetting-utils';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition, ConfigPresetItemReference, ConfigPresetListItemsArgs } from '../configPreset-types';
import { type ConfigPresetComputedItem, type ConfigPresetImporter, type ConfigPresetImportPlan, configPresetTargets } from '../import/configPreset-import-types';
import { customizationGroup, matchesListArgs, pageConfigPresetItems, toAppliedStatus, toComputedItem } from './common-configPreset-registry';
import { GROUPS_FAMILY_ID } from './groups-configPreset-registry';
import { KILL_CHAIN_PHASES_FAMILY_ID } from './killChainPhases-configPreset-registry';

export const ATTRIBUTES_FAMILY_ID = 'attributes';

const DEPENDENCY_FAMILIES: Record<string, string> = {
  [ENTITY_TYPE_GROUP]: GROUPS_FAMILY_ID,
  [ENTITY_TYPE_KILL_CHAIN_PHASE]: KILL_CHAIN_PHASES_FAMILY_ID,
};

const hasAttributesSettings = ({ target_type: type }: BasicStoreEntityEntitySetting) => {
  try {
    return getAvailableSettings(type).includes('attributes_configuration');
  } catch {
    return false;
  }
};

const matchesType = (entitySetting: BasicStoreEntityEntitySetting, args: ConfigPresetListItemsArgs) => {
  return matchesListArgs({ id: entitySetting.target_type } as ConfigPresetItemDefinition, args);
};

const isCustomized = (entitySetting: BasicStoreEntityEntitySetting) => (getAttributesConfiguration(entitySetting) ?? []).length > 0;

const referenceIdsOf = (entitySetting: BasicStoreEntityEntitySetting) => {
  return (getAttributesConfiguration(entitySetting) ?? []).flatMap((attribute) => attributeReferenceIds(entitySetting.target_type, attribute)).filter(isInternalId);
};

// One item per entity type, whose id is the type; it depends on the groups and kill chain phases its default values point to
const attributesItems = async (context: AuthContext, user: AuthUser, settings: BasicStoreEntityEntitySetting[]): Promise<ConfigPresetItemDefinition[]> => {
  const ids = [...new Set(settings.flatMap(referenceIdsOf))];
  const found = ids.length > 0 ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids, { baseData: true }) : {};
  return settings.map((entitySetting) => {
    const dependsOn: ConfigPresetItemReference[] = [...new Set(referenceIdsOf(entitySetting))]
      .map((id) => found[id])
      .filter((entity) => entity && DEPENDENCY_FAMILIES[entity.entity_type])
      .map((entity) => ({ type: DEPENDENCY_FAMILIES[entity.entity_type], id: entity.standard_id }));
    return {
      id: entitySetting.target_type,
      label: entitySetting.target_type,
      translatable: false,
      dependsOn,
      exporter: async (ctx) => exportAttributesConfiguration(ctx, entitySetting),
    };
  });
};

const findAttributesSettings = async (context: AuthContext, user: AuthUser) => {
  const entitySettings = await findAllEntitySettings(context, user);
  return entitySettings.filter(hasAttributesSettings).sort((a, b) => a.target_type.localeCompare(b.target_type));
};

// The standard ids the earlier items of a dry run create: the bundle id of a group or a kill chain phase is its standard id,
// and a group imported as a copy is written under the standard id of its copy
const plannedIdsOf = (plan: ConfigPresetImportPlan) => new Set([
  ...[...plan.created].map((key) => key.slice(key.indexOf('/') + 1)),
  ...[...configPresetTargets(plan, GROUPS_FAMILY_ID).values()].filter((target): target is string => !!target),
]);

const attributesImporter: ConfigPresetImporter = {
  compute: async (context, user, item, plan, mode): Promise<ConfigPresetComputedItem> => {
    const { target_type: targetType } = item.configuration;
    const label = { label: item.id, translatable: false };
    if (typeof targetType === 'string' && targetType.trim() && targetType.trim() !== item.id) {
      return { ...label, exists: false, conflict: false, status: 'failed', reason: 'The id of the item is not its entity type' };
    }
    const options = { mode, dryRun: true, plannedIds: plannedIdsOf(plan), targets: configPresetTargets(plan, GROUPS_FAMILY_ID) };
    const result = await importAttributesConfiguration(context, user, item.configuration, options);
    const attributes = result.configuration?.attributes_configuration ?? [];
    return toComputedItem(label, result, result.configuration ? [{ key: 'attributes_configuration', value: attributes.map(({ name }) => name).sort().join(', ') || null }] : []);
  },
  apply: async (context, user, item, computed, mode, plan) => {
    const result = await importAttributesConfiguration(context, user, item.configuration, { mode, targets: configPresetTargets(plan, GROUPS_FAMILY_ID) });
    return toAppliedStatus(result, computed);
  },
};

// The listing and the export of every item hold the customized entity types only; an item asked by its entity type (the export of the
// Attributes tab) is the settings of the type even when none is customized: imported, it resets the settings of the type.
export const attributesFamily: ConfigPresetFamilyDefinition = {
  id: ATTRIBUTES_FAMILY_ID,
  label: 'Attributes',
  description: 'Mandatory attributes, default values and scales of the entity types',
  group: customizationGroup,
  directory: 'customization/attributes',
  scopeKey: 'target_type',
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  importer: attributesImporter,
  listItems: async (context, user, args) => {
    const customized = (await findAttributesSettings(context, user)).filter(isCustomized).filter((setting) => matchesType(setting, args));
    return pageConfigPresetItems(await attributesItems(context, user, customized), args);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    const settings = await findAttributesSettings(context, user);
    const candidates = (ids ? settings : settings.filter(isCustomized)).filter((setting) => matchesType(setting, { ids, excludedIds }));
    return attributesItems(context, user, candidates);
  },
};
