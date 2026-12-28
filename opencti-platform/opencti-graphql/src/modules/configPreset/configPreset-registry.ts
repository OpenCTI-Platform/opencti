import { isFeatureEnabled, PLATFORM_VERSION } from '../../config/conf';
import type { AuthContext, AuthUser } from '../../types/user';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition, ConfigPresetItemFile, ConfigPresetItemAttachment } from './configPreset-types';
import { platformFamily } from './registry/platform-configPreset-registry';
import { brandingFamily } from './registry/branding-configPreset-registry';
import { messagesFamily } from './registry/messages-configPreset-registry';
import { hiddenEntityTypesFamily } from './registry/hiddenEntityTypes-configPreset-registry';
import { whitemarkFamily } from './registry/whitemark-configPreset-registry';
import { markingsFamily } from './registry/markings-configPreset-registry';
import { rolesFamily } from './registry/roles-configPreset-registry';
import { groupsFamily } from './registry/groups-configPreset-registry';
import { policiesFamily } from './registry/policies-configPreset-registry';
import { authenticationProvidersFamily, authenticationSettingsFamily } from './registry/authentications-configPreset-registry';
import { emailTemplatesFamily } from './registry/emailTemplates-configPreset-registry';
import { decayExclusionRulesFamily, decayRulesFamily } from './registry/decayRules-configPreset-registry';
import { disseminationListsFamily } from './registry/disseminationLists-configPreset-registry';
import { labelsFamily } from './registry/labels-configPreset-registry';
import { connectorsFamily } from './registry/connectors-configPreset-registry';
import { csvFeedsFamily, jsonFeedsFamily, rssFeedsFamily, taxiiFeedsFamily } from './registry/ingestion-configPreset-registry';
import { ruleEngineFamily } from './registry/ruleEngine-configPreset-registry';
import { playbooksFamily } from './registry/playbooks-configPreset-registry';
import { isEnterpriseEditionUpToDate } from '../../enterprise-edition/ee';
import { exclusionListsFamily } from './registry/exclusionLists-configPreset-registry';
import { killChainPhasesFamily } from './registry/killChainPhases-configPreset-registry';
import { vocabulariesFamily } from './registry/vocabularies-configPreset-registry';
import { statusTemplatesFamily } from './registry/statusTemplates-configPreset-registry';
import { caseTemplatesFamily } from './registry/caseTemplates-configPreset-registry';
import { fintelDesignsFamily } from './registry/fintelDesigns-configPreset-registry';
import { fintelTemplatesFamily } from './registry/fintelTemplates-configPreset-registry';
import { customViewsFamily } from './registry/customViews-configPreset-registry';
import { overviewLayoutsFamily } from './registry/overviewLayouts-configPreset-registry';
import { attributesFamily } from './registry/attributes-configPreset-registry';
import { workflowsFamily } from './registry/workflows-configPreset-registry';
import { savedFiltersFamily } from './registry/savedFilters-configPreset-registry';
import { dashboardsFamily } from './registry/dashboards-configPreset-registry';
import { formIntakesFamily } from './registry/formIntakes-configPreset-registry';

export { BRANDING_FAMILY_ID } from './registry/common-configPreset-registry';

// In registry order, the categories of the spec table: Platform settings (platform, branding, messages, whitemark), then Data model, then Security & Access,
// then Taxonomy, then Customization, then Dashboards (after the labels and phases their filters point to), then Integrations, then Automation & Rules.
// Each family is defined in its own file under registry/.
export const CONFIG_PRESET_FAMILIES: ConfigPresetFamilyDefinition[] = [
  platformFamily,
  brandingFamily,
  messagesFamily,
  whitemarkFamily,
  hiddenEntityTypesFamily,
  markingsFamily,
  rolesFamily,
  groupsFamily,
  policiesFamily,
  authenticationSettingsFamily,
  authenticationProvidersFamily,
  emailTemplatesFamily,
  disseminationListsFamily,
  labelsFamily,
  exclusionListsFamily,
  killChainPhasesFamily,
  vocabulariesFamily,
  statusTemplatesFamily,
  caseTemplatesFamily,
  dashboardsFamily,
  overviewLayoutsFamily,
  attributesFamily,
  customViewsFamily,
  workflowsFamily,
  savedFiltersFamily,
  decayRulesFamily,
  decayExclusionRulesFamily,
  connectorsFamily,
  rssFeedsFamily,
  csvFeedsFamily,
  jsonFeedsFamily,
  taxiiFeedsFamily,
  formIntakesFamily,
  playbooksFamily,
  ruleEngineFamily,
  fintelDesignsFamily,
  fintelTemplatesFamily,
];

// A family behind a feature flag is only known on a platform that has the flag on: without it the platform neither lists it,
// nor exports it, nor reads its items from a bundle, as for a family of a newer platform.
export const isConfigPresetFamilyEnabled = (family: ConfigPresetFamilyDefinition) => !family.featureFlag || isFeatureEnabled(family.featureFlag);

// The families this platform knows: every listing and every lookup of the export and of the import goes through it, never through the registry
export const getConfigPresetFamilies = () => CONFIG_PRESET_FAMILIES.filter(isConfigPresetFamilyEnabled);

// How the result of an item is shown next to its family: the name of its type, its place in the registry and its group.
// A type the registry does not know (a bundle of a newer platform) is its own group.
export const getConfigPresetFamilyDisplay = (type: string) => {
  const families = getConfigPresetFamilies();
  const index = families.findIndex(({ id }) => id === type);
  const family = families[index];
  return {
    type_label: family?.label ?? type,
    type_index: Math.max(index, 0),
    group: family ? { key: family.group.id, label: family.group.label } : { key: type, label: type },
  };
};

// Whether the platform can use a family: its feature flag is on, and it has the Enterprise Edition when the family requires it.
// The single place that knows the rule, for the export and the import of any family that sets featureFlag or requiresEnterpriseEdition.
// The license is read from the database: the screens ask right after a license was activated, which the settings cache may not know yet.
export const isConfigPresetFamilyAvailable = async (context: AuthContext, family: ConfigPresetFamilyDefinition) => {
  if (!isConfigPresetFamilyEnabled(family)) {
    return false;
  }
  return !family.requiresEnterpriseEdition || isEnterpriseEditionUpToDate(context);
};

export const configPresetItemFilePath = (family: ConfigPresetFamilyDefinition, item: ConfigPresetItemDefinition) => {
  return `${family.directory}/${item.fileName ?? `${item.id}.json`}`;
};

// The path from the zip root of the attachment an item carries, next to its JSON
export const configPresetItemAttachmentPath = (family: ConfigPresetFamilyDefinition, attachment: ConfigPresetItemAttachment) => {
  return `${family.directory}/${attachment.name}`;
};

// The type written in the item files and in dependencies.json: `<group id>.<category id>`
export const configPresetFamilyType = (family: ConfigPresetFamilyDefinition) => `${family.group.id}.${family.id}`;

export const exportConfigPresetItem = async (
  context: AuthContext,
  user: AuthUser,
  family: ConfigPresetFamilyDefinition,
  item: ConfigPresetItemDefinition,
): Promise<ConfigPresetItemFile> => {
  return {
    openCTI_version: PLATFORM_VERSION,
    type: configPresetFamilyType(family),
    // The id of the item: the static id, or the standard id of an entity, never an internal id
    id: item.id,
    configuration: await item.exporter(context, user),
    ...(item.attachment ? { attachment: configPresetItemAttachmentPath(family, item.attachment) } : {}),
  };
};
