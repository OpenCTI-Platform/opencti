import type { AuthContext, AuthUser } from '../../types/user';
import { fullEntitiesList } from '../../database/middleware-loader';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import { configImportValidationReason } from '../configImport/configImport-utils';
import { entitySettingEditField, entitySettingsEditField, findByType, getOverviewLayoutCustomization } from './entitySetting-domain';
import {
  type HiddenEntityTypesImportConfiguration,
  hiddenEntityTypesImportSchema,
  type OverviewLayoutImportConfiguration,
  overviewLayoutImportSchema,
} from './entitySetting-import-schema';
import { schemaOverviewLayoutCustomization } from '../../schema/schema-overviewLayoutCustomization';
import { ENTITY_TYPE_ENTITY_SETTING, type BasicStoreEntityEntitySetting } from './entitySetting-types';
import { getAvailableSettings } from './entitySetting-utils';

export type HiddenEntityTypesImportCode = 'invalid' | 'not_overwrite' | 'cannot_be_hidden' | 'unchanged';

export type HiddenEntityTypesImportResult = ConfigImportResult<HiddenEntityTypesImportConfiguration, HiddenEntityTypesImportCode>;

const PLATFORM_HIDDEN_TYPE = 'platform_hidden_type';

// A type with an entity setting that does not offer the hiding (or that the platform does not support for entity settings) cannot be hidden
const canBeHidden = (type: string) => {
  try {
    return getAvailableSettings(type).includes(PLATFORM_HIDDEN_TYPE);
  } catch {
    return false;
  }
};

const refused = (
  status: 'failed' | 'skipped',
  code: HiddenEntityTypesImportCode,
  reason: string,
  configuration?: HiddenEntityTypesImportConfiguration,
): HiddenEntityTypesImportResult => ({ status, code, reason, exists: true, configuration });

// The entity types hidden for the whole platform become the ones of the configuration: the listed types are hidden, and the types
// hidden now that are not listed are shown again. Every type is checked before any is written: a type of the configuration that this
// platform does not know, or cannot hide, refuses all of it. It always exists, and has no copy, so only an overwrite writes it.
// A dry run decides the same result and writes nothing.
export const importHiddenEntityTypes = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  { mode, dryRun = false }: ConfigImportOptions,
): Promise<HiddenEntityTypesImportResult> => {
  const parsed = hiddenEntityTypesImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return refused('failed', 'invalid', configImportValidationReason(parsed.error));
  }
  if (mode !== ConfigImportMode.Overwrite) {
    return refused('skipped', 'not_overwrite', 'Already exists', parsed.data);
  }
  const wanted = new Set(parsed.data.hidden_entity_types);
  const entitySettings = await fullEntitiesList<BasicStoreEntityEntitySetting>(context, user, [ENTITY_TYPE_ENTITY_SETTING]);
  const settingOf = new Map(entitySettings.map((entitySetting) => [entitySetting.target_type, entitySetting]));
  const cannotBeHidden = [...wanted].filter((type) => !settingOf.has(type) || !canBeHidden(type)).sort();
  if (cannotBeHidden.length > 0) {
    return refused('failed', 'cannot_be_hidden', `Entity types that cannot be hidden: ${cannotBeHidden.join(', ')}`, parsed.data);
  }
  const toHide = entitySettings.filter((entitySetting) => wanted.has(entitySetting.target_type) && !entitySetting.platform_hidden_type);
  const toShow = entitySettings.filter((entitySetting) => !wanted.has(entitySetting.target_type) && entitySetting.platform_hidden_type);
  if (toHide.length === 0 && toShow.length === 0) {
    return refused('skipped', 'unchanged', 'Already up to date', parsed.data);
  }
  if (!dryRun) {
    if (toHide.length > 0) {
      await entitySettingsEditField(context, user, toHide.map(({ id }) => id), [{ key: PLATFORM_HIDDEN_TYPE, value: [true] }]);
    }
    if (toShow.length > 0) {
      await entitySettingsEditField(context, user, toShow.map(({ id }) => id), [{ key: PLATFORM_HIDDEN_TYPE, value: [false] }]);
    }
  }
  // The types shown again are the part of the replacement the configuration does not list: the admin is told, on a dry run too
  const shownAgain = toShow.map(({ target_type: type }) => type).sort();
  return {
    status: 'overwritten',
    exists: true,
    configuration: parsed.data,
    ...(shownAgain.length > 0 ? { reason: `Entity types shown again: ${shownAgain.join(', ')}` } : {}),
  };
};

export type OverviewLayoutImportCode = 'invalid' | 'not_overwrite' | 'unknown_type' | 'unchanged';

export type OverviewLayoutImportResult = ConfigImportResult<OverviewLayoutImportConfiguration, OverviewLayoutImportCode>;

const OVERVIEW_LAYOUT_CUSTOMIZATION = 'overview_layout_customization';

type OverviewWidget = { key: string; width: number };

const sameOverviewLayout = (a: OverviewWidget[], b: OverviewWidget[]) => {
  return a.length === b.length && a.every((widget, index) => widget.key === b[index].key && widget.width === b[index].width);
};

const defaultOverviewLayout = (type: string) => schemaOverviewLayoutCustomization.get(type) ?? [];

export const isOverviewLayoutCustomized = (entitySetting: BasicStoreEntityEntitySetting) => {
  const stored = (entitySetting.overview_layout_customization ?? []).filter(Boolean);
  const defaults = defaultOverviewLayout(entitySetting.target_type);
  return defaults.length > 0 && stored.length > 0 && !sameOverviewLayout(stored, defaults);
};

export const exportOverviewLayout = (entitySetting: BasicStoreEntityEntitySetting): OverviewLayoutImportConfiguration => ({
  target_type: entitySetting.target_type,
  overview_layout_customization: (getOverviewLayoutCustomization(entitySetting) ?? []).map(({ key, width }) => ({ key, width: width === 12 ? 12 : 6 })),
});

// The layout of the entity type becomes the one of the configuration. A widget this platform does not know for the type is left out,
// a widget of the type the configuration does not list is added at its default width: both are reported. Labels are the ones of this platform.
// A layout that is the default one resets the customization. It always exists, so only an overwrite writes it.
export const importOverviewLayout = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  { mode, dryRun = false }: ConfigImportOptions,
): Promise<OverviewLayoutImportResult> => {
  const parsed = overviewLayoutImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return { status: 'failed', code: 'invalid', reason: configImportValidationReason(parsed.error), exists: false };
  }
  const { target_type: targetType, overview_layout_customization: widgets } = parsed.data;
  const defaults = defaultOverviewLayout(targetType);
  const entitySetting = defaults.length > 0 ? await findByType(context, user, targetType) : undefined;
  if (!entitySetting) {
    return { status: 'failed', code: 'unknown_type', reason: `Entity type without overview layout: ${targetType}`, exists: false, configuration: parsed.data };
  }
  if (mode !== ConfigImportMode.Overwrite) {
    return { status: 'skipped', code: 'not_overwrite', reason: 'Already exists', exists: true, configuration: parsed.data };
  }
  const defaultOf = new Map(defaults.map((widget) => [widget.key, widget]));
  const listed = new Set(widgets.map(({ key }) => key));
  const unknown = widgets.filter(({ key }) => !defaultOf.has(key)).map(({ key }) => key);
  const added = defaults.filter(({ key }) => !listed.has(key));
  const layout = [
    ...widgets.filter(({ key }) => defaultOf.has(key)).map(({ key, width }) => ({ key, width, label: defaultOf.get(key)?.label ?? key })),
    ...added.map(({ key, width, label }) => ({ key, width, label })),
  ];
  const notes = [
    unknown.length > 0 ? `Widgets unknown on this platform, left out: ${unknown.join(', ')}` : undefined,
    added.length > 0 ? `Widgets added at their default width: ${added.map(({ key }) => key).join(', ')}` : undefined,
  ].filter(Boolean);
  if (sameOverviewLayout(getOverviewLayoutCustomization(entitySetting) ?? [], layout)) {
    return { status: 'skipped', code: 'unchanged', reason: ['Already up to date', ...notes].join('. '), exists: true, configuration: parsed.data };
  }
  if (!dryRun) {
    const value = sameOverviewLayout(layout, defaults) ? [null] : layout;
    await entitySettingEditField(context, user, entitySetting.id, [{ key: OVERVIEW_LAYOUT_CUSTOMIZATION, value }]);
  }
  return { status: 'overwritten', exists: true, configuration: parsed.data, ...(notes.length > 0 ? { reason: notes.join('. ') } : {}) };
};
