import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import type { AuthContext, AuthUser } from '../../../types/user';
import { ConfigImportMode } from '../../configImport/configImport-types';
import { configImportMemberGroupIds, findConfigImportMembers } from '../../configImport/configImport-members';
import { findAllNotifiers } from '../../notifier/notifier-domain';
import { exportNotifier } from '../../notifier/notifier-export';
import { importNotifier } from '../../notifier/notifier-import';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import { type ConfigPresetImporter, type ConfigPresetImportPlan, configPresetPlanKey, configPresetTargets } from '../import/configPreset-import-types';
import { customizationGroup, matchesListArgs, pageConfigPresetItems, plannedNamesOf, toAppliedItem, toComputedItem } from './common-configPreset-registry';
import { GROUPS_FAMILY_ID } from './groups-configPreset-registry';

export const NOTIFIERS_FAMILY_ID = 'notifiers';

// The notifiers created on the platform, each one depending on the groups it is shared with. The static ones (the user interface, the default
// mailer) are not entities: they are on every platform. The standard id of a notifier is random: an import matches it by its name
const notifierItems = async (context: AuthContext, user: AuthUser): Promise<ConfigPresetItemDefinition[]> => {
  const notifiers = await findAllNotifiers(context, user);
  const found = await findConfigImportMembers(notifiers.map((notifier) => notifier.restricted_members ?? []), context);
  return notifiers
    .sort((a, b) => a.name.localeCompare(b.name) || a.standard_id.localeCompare(b.standard_id))
    .map((notifier) => ({
      id: notifier.standard_id,
      label: notifier.name,
      translatable: false,
      dependsOn: configImportMemberGroupIds(notifier.restricted_members, found).map((id) => ({ type: GROUPS_FAMILY_ID, id })),
      exporter: async (ctx) => exportNotifier(ctx, notifier),
    }));
};

// The standard ids the earlier items of a dry run create (a group...), and the copies of the groups
const plannedIdsOf = (plan: ConfigPresetImportPlan) => new Set([
  ...[...plan.created].map((key) => key.slice(key.indexOf('/') + 1)),
  ...[...configPresetTargets(plan, GROUPS_FAMILY_ID).values()].filter((target): target is string => !!target),
]);

const notifiersImporter: ConfigPresetImporter = {
  // The bundle id cannot be checked against the content: the notifier is matched by its name, not by its id
  compute: async (context, user, item, plan, mode) => {
    const { name } = item.configuration;
    const label = { label: typeof name === 'string' && name.trim() ? name.trim() : item.id, translatable: false };
    const options = {
      mode,
      dryRun: true,
      reservedNames: plannedNamesOf(plan, NOTIFIERS_FAMILY_ID),
      plannedIds: plannedIdsOf(plan),
      targets: configPresetTargets(plan, GROUPS_FAMILY_ID),
      credentials: plan.credentials?.get(configPresetPlanKey(NOTIFIERS_FAMILY_ID, item.id)),
    };
    const result = await importNotifier(context, user, item.configuration, options);
    return { ...toComputedItem(label, result), credentials: result.credentials };
  },
  apply: async (context, user, item, computed, mode, plan) => {
    const result = await importNotifier(context, user, item.configuration, {
      mode,
      targets: configPresetTargets(plan, GROUPS_FAMILY_ID),
      credentials: plan.credentials?.get(configPresetPlanKey(NOTIFIERS_FAMILY_ID, item.id)),
    });
    return toAppliedItem(result, computed);
  },
};

// The notifiers of triggers and playbooks, without their secrets: the url of a webhook and its sensitive headers and parameters are asked at import.
// An import matches a notifier by its name: it overwrites it, or adds a copy under a free name
export const notifiersFamily: ConfigPresetFamilyDefinition = {
  importer: notifiersImporter,
  importModes: [ConfigImportMode.Overwrite, ConfigImportMode.Copy],
  id: NOTIFIERS_FAMILY_ID,
  label: 'Notifiers',
  description: 'Notifiers of triggers and playbooks, without their credentials',
  group: customizationGroup,
  directory: 'customization/notifiers',
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  listItems: async (context, user, args) => {
    const searched = args.search?.trim().toLowerCase();
    const items = (await notifierItems(context, user)).filter((item) => matchesListArgs(item, args) && (!searched || item.label.toLowerCase().includes(searched)));
    return pageConfigPresetItems(items, args);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    return (await notifierItems(context, user)).filter((item) => matchesListArgs(item, { ids, excludedIds }));
  },
};
