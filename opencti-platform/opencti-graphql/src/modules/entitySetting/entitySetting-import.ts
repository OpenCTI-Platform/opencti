import * as R from 'ramda';
import type { AuthContext, AuthUser } from '../../types/user';
import { fullEntitiesList, internalFindByIdsMapped } from '../../database/middleware-loader';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import { configImportValidationReason } from '../configImport/configImport-utils';
import { MEMBER_ACCESS_RIGHT_ADMIN, SYSTEM_USER } from '../../utils/access';
import { schemaAttributesDefinition } from '../../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import type { BasicStoreObject } from '../../types/store';
import { checkDefaultAuthorizedMembers, entitySettingEditField, entitySettingsEditField, findByType, getOverviewLayoutCustomization } from './entitySetting-domain';
import { type AttributeReference, attributeReferenceIds, mapAttributeReferences, parseAuthorizedMember } from './entitySetting-export';
import { INPUT_AUTHORIZED_MEMBERS } from '../../schema/general';
import { validateEntitySettingUpdate } from './entitySetting-validators';
import {
  type AttributesConfigurationImportConfiguration,
  attributesConfigurationImportSchema,
  type HiddenEntityTypesImportConfiguration,
  hiddenEntityTypesImportSchema,
  type OverviewLayoutImportConfiguration,
  overviewLayoutImportSchema,
} from './entitySetting-import-schema';
import { ENTITY_TYPE_ENTITY_SETTING, type BasicStoreEntityEntitySetting } from './entitySetting-types';
import { defaultOverviewLayout, getAttributesConfiguration, getAvailableSettings, sameOverviewLayout } from './entitySetting-utils';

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

export type AttributesConfigurationImportCode = 'invalid' | 'not_overwrite' | 'unknown_type' | 'authorized_members_missing' | 'invalid_settings' | 'unchanged';

export type AttributesConfigurationImportResult = ConfigImportResult<AttributesConfigurationImportConfiguration, AttributesConfigurationImportCode>;

export interface AttributesConfigurationImportOptions extends ConfigImportOptions {
  // The standard ids the earlier items of a dry run create (a group, a kill chain phase): a default value pointing to one is kept
  plannedIds?: Set<string>;
  // The standard id a group of the bundle is written under (its copy), by bundle id: null when it is not written
  targets?: Map<string, string | null>;
}

const ATTRIBUTES_CONFIGURATION = 'attributes_configuration';

type ImportedAttribute = AttributesConfigurationImportConfiguration['attributes_configuration'][number];

const hasAttributesConfiguration = (type: string) => {
  try {
    return getAvailableSettings(type).includes(ATTRIBUTES_CONFIGURATION);
  } catch {
    return false;
  }
};

const isKnownAttribute = (type: string, name: string) => !!schemaAttributesDefinition.getAttribute(type, name) || !!schemaRelationsRefDefinition.getRelationRef(type, name);

// What differs between two settings is what is written: the order of the attributes is not
const sameAttributesConfiguration = (a: ImportedAttribute[], b: ImportedAttribute[]) => {
  const normalize = (attributes: ImportedAttribute[]) => R.sortBy(R.prop('name'), attributes.map(({ name, mandatory, default_values, scale }) => ({
    name,
    mandatory: mandatory ?? false,
    default_values: default_values ?? [],
    scale: scale ?? null,
  })));
  return R.equals(normalize(a), normalize(b));
};

const errorReason = (error: unknown) => (error instanceof Error ? error.message : String(error));

// The attribute settings of the entity type (mandatory, default values, scales) become the ones of the configuration: an attribute it does
// not list goes back to its default. An attribute this platform does not know for the type is left out, a default value pointing to what
// the platform does not have (or to an entity of a type the attribute does not accept) is left out: both are reported. A default
// authorized member that cannot be found refuses the item. A setting the module refuses (an attribute that cannot be mandatory, a scale
// out of bounds, no admin among the default authorized members) refuses the item. It always exists, so only an overwrite writes it.
export const importAttributesConfiguration = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  { mode, dryRun = false, plannedIds, targets }: AttributesConfigurationImportOptions,
): Promise<AttributesConfigurationImportResult> => {
  const parsed = attributesConfigurationImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return { status: 'failed', code: 'invalid', reason: configImportValidationReason(parsed.error), exists: false };
  }
  const { target_type: targetType, attributes_configuration: attributes, references = {} } = parsed.data;
  const entitySetting = hasAttributesConfiguration(targetType) ? await findByType(context, user, targetType) : undefined;
  if (!entitySetting) {
    return { status: 'failed', code: 'unknown_type', reason: `Entity type without attribute settings: ${targetType}`, exists: false, configuration: parsed.data };
  }
  if (mode !== ConfigImportMode.Overwrite) {
    return { status: 'skipped', code: 'not_overwrite', reason: 'Already exists', exists: true, configuration: parsed.data };
  }
  const known = attributes.filter(({ name }) => isKnownAttribute(targetType, name));
  const unknown = attributes.filter(({ name }) => !isKnownAttribute(targetType, name)).map(({ name }) => name);
  const targetOf = (id: string) => (targets?.has(id) ? targets.get(id) ?? null : id);
  const lookupIds = [...new Set(known.flatMap((attribute) => attributeReferenceIds(targetType, attribute)).map(targetOf))].filter((id): id is string => !!id);
  const found = lookupIds.length > 0 ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, lookupIds, { mapWithAllIds: true }) : {};
  const missing = new Set<string>();
  const missingMembers = new Set<string>();
  const planned = new Set<string>();
  // A default value is kept when it points to an entity of a type the attribute accepts (an identity as author, a group as restriction)
  const resolve = ({ id, types }: AttributeReference) => {
    const target = targetOf(id);
    const entity = target ? found[target] : undefined;
    if (entity && [entity.entity_type, ...(entity.parent_types ?? [])].some((type) => types.includes(type))) {
      return entity.internal_id;
    }
    if (!entity && dryRun && target && plannedIds?.has(target)) {
      planned.add(id);
      return id;
    }
    return undefined;
  };
  const wanted = known.map((attribute) => mapAttributeReferences(targetType, attribute, (reference) => {
    const internalId = resolve(reference);
    if (!internalId) {
      (attribute.name === INPUT_AUTHORIZED_MEMBERS ? missingMembers : missing).add(references[reference.id] ?? reference.id);
    }
    return internalId;
  }));
  // Leaving out a default authorized member, or one of its restrictions, would give access to other users than the configuration says
  if (missingMembers.size > 0) {
    const reason = `Default authorized members not found on this platform: ${[...missingMembers].sort().join(', ')}`;
    return { status: 'failed', code: 'authorized_members_missing', reason, exists: true, configuration: parsed.data };
  }
  const current = (getAttributesConfiguration(entitySetting) ?? []) as ImportedAttribute[];
  const wantedNames = new Set(wanted.map(({ name }) => name));
  const reset = current.filter(({ name }) => !wantedNames.has(name)).map(({ name }) => name).sort();
  const notes = [
    unknown.length > 0 ? `Attributes unknown on this platform, left out: ${unknown.join(', ')}` : undefined,
    missing.size > 0 ? `Default values not found on this platform, left out: ${[...missing].sort().join(', ')}` : undefined,
    reset.length > 0 ? `Attributes reset to their default: ${reset.join(', ')}` : undefined,
  ].filter(Boolean);
  if (sameAttributesConfiguration(current, wanted)) {
    return { status: 'skipped', code: 'unchanged', reason: ['Already up to date', ...notes].join('. '), exists: true, configuration: parsed.data };
  }
  const value = JSON.stringify(wanted);
  try {
    await validateEntitySettingUpdate(context, user, { [ATTRIBUTES_CONFIGURATION]: value }, entitySetting as unknown as Record<string, unknown>);
    // An admin the import creates (a group) is not there yet: whether it gives admin access is known once it is written.
    // The preview can then say overwritten while the import fails, if the group's role lacks KNOWLEDGE_KNUPDATE_KNMANAGEAUTHMEMBERS
    const plannedAdmin = (wanted.find(({ name }) => name === INPUT_AUTHORIZED_MEMBERS)?.default_values ?? [])
      .map(parseAuthorizedMember)
      .some((member) => member?.access_right === MEMBER_ACCESS_RIGHT_ADMIN && planned.has(member.id));
    if (!plannedAdmin) {
      await checkDefaultAuthorizedMembers(context, wanted);
    }
    if (!dryRun) {
      await entitySettingEditField(context, user, entitySetting.id, [{ key: ATTRIBUTES_CONFIGURATION, value: [value] }]);
    }
  } catch (error) {
    return { status: 'failed', code: 'invalid_settings', reason: errorReason(error), exists: true, configuration: parsed.data };
  }
  return { status: 'overwritten', exists: true, configuration: parsed.data, ...(notes.length > 0 ? { reason: notes.join('. ') } : {}) };
};
