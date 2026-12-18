import * as R from 'ramda';
import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import { internalFindByIdsMapped } from '../../../database/middleware-loader';
import { ENTITY_TYPE_GROUP } from '../../../schema/internalObject';
import type { BasicStoreObject } from '../../../types/store';
import type { AuthContext, AuthUser } from '../../../types/user';
import { SYSTEM_USER } from '../../../utils/access';
import { ConfigImportMode } from '../../configImport/configImport-types';
import { findAllSavedFilters } from '../../savedFilter/savedFilter-domain';
import { exportSavedFilter, SAVED_FILTER_MEMBER_TYPES } from '../../savedFilter/savedFilter-export';
import { isAllMembers } from '../../savedFilter/savedFilter-import-schema';
import { importSavedFilter } from '../../savedFilter/savedFilter-import';
import type { BasicStoreEntitySavedFilter } from '../../savedFilter/savedFilter-types';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import { type ConfigPresetImporter, type ConfigPresetImportPlan, configPresetTargets } from '../import/configPreset-import-types';
import { customizationGroup, matchesListArgs, pageConfigPresetItems, plannedNamesOf, toAppliedItem, toComputedItem } from './common-configPreset-registry';
import { GROUPS_FAMILY_ID } from './groups-configPreset-registry';

export const SAVED_FILTERS_FAMILY_ID = 'savedFilters';
// The names and scopes of the items of the bundle, apart from the names they take
const SAVED_FILTERS_BUNDLE_KEYS = `${SAVED_FILTERS_FAMILY_ID}.bundle`;

const savedFilterLabel = (name: string, scope: string) => `${name} (${scope})`;

// The saved filters shared with a group, an organization or the whole platform: a private one, or one shared with users only, belongs to its users.
// Each one depends on the groups it is shared with
const savedFilterItems = async (context: AuthContext, user: AuthUser): Promise<ConfigPresetItemDefinition[]> => {
  const savedFilters = await findAllSavedFilters(context, user);
  const memberIds = [...new Set(savedFilters.flatMap((savedFilter) => (savedFilter.restricted_members ?? [])
    .flatMap((member) => [member.id, ...(member.groups_restriction_ids ?? [])])))]
    .filter((id) => !isAllMembers(id));
  const found = memberIds.length > 0
    ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, memberIds, { baseData: true, type: SAVED_FILTER_MEMBER_TYPES })
    : {};
  const isConfigurationMember = (id: string) => isAllMembers(id) || !!found[id];
  return savedFilters
    .filter((savedFilter) => (savedFilter.restricted_members ?? []).some((member) => isConfigurationMember(member.id)))
    .sort((a, b) => a.name.localeCompare(b.name) || a.scope.localeCompare(b.scope))
    .map((savedFilter: BasicStoreEntitySavedFilter) => ({
      id: savedFilter.standard_id,
      label: savedFilterLabel(savedFilter.name, savedFilter.scope),
      translatable: false,
      dependsOn: R.uniqBy((dependency) => dependency.id, (savedFilter.restricted_members ?? [])
        .flatMap((member) => [member.id, ...(member.groups_restriction_ids ?? [])])
        .filter((id) => found[id]?.entity_type === ENTITY_TYPE_GROUP)
        .map((id) => ({ type: GROUPS_FAMILY_ID, id: found[id].standard_id }))),
      exporter: async (ctx, exportUser) => exportSavedFilter(ctx, exportUser, savedFilter),
    }));
};

// The standard ids the earlier items of a dry run create (a group, a label, a marking...), and the copies of the groups
const plannedIdsOf = (plan: ConfigPresetImportPlan) => new Set([
  ...[...plan.created].map((key) => key.slice(key.indexOf('/') + 1)),
  ...[...configPresetTargets(plan, GROUPS_FAMILY_ID).values()].filter((target): target is string => !!target),
]);

const savedFiltersImporter: ConfigPresetImporter = {
  // The bundle id cannot be checked against the content: the saved filter is matched by its name and its scope, not by its id
  compute: async (context, user, item, plan, mode) => {
    const { name, scope } = item.configuration;
    const label = {
      label: typeof name === 'string' && name.trim() && typeof scope === 'string' ? savedFilterLabel(name.trim(), scope.trim()) : item.id,
      translatable: false,
    };
    const options = {
      mode,
      dryRun: true,
      reservedNames: plannedNamesOf(plan, SAVED_FILTERS_FAMILY_ID),
      bundleKeys: plannedNamesOf(plan, SAVED_FILTERS_BUNDLE_KEYS),
      plannedIds: plannedIdsOf(plan),
      targets: configPresetTargets(plan, GROUPS_FAMILY_ID),
    };
    return toComputedItem(label, await importSavedFilter(context, user, item.configuration, options));
  },
  apply: async (context, user, item, computed, mode, plan) => {
    const result = await importSavedFilter(context, user, item.configuration, { mode, targets: configPresetTargets(plan, GROUPS_FAMILY_ID) });
    return toAppliedItem(result, computed);
  },
};

// The saved searches shared with groups, organizations or the whole platform. An import matches one by its name in its scope (the list it belongs to):
// it overwrites it, or adds a copy under a free name. The importing user owns what it creates; a filter value the platform does not have stays as it is
export const savedFiltersFamily: ConfigPresetFamilyDefinition = {
  importer: savedFiltersImporter,
  importModes: [ConfigImportMode.Overwrite, ConfigImportMode.Copy],
  id: SAVED_FILTERS_FAMILY_ID,
  label: 'Saved searches',
  description: 'Saved filters shared with groups, organizations or the whole platform',
  group: customizationGroup,
  directory: 'customization/saved_filters',
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  scopeKey: 'scope',
  listItems: async (context, user, args) => {
    const searched = args.search?.trim().toLowerCase();
    const items = (await savedFilterItems(context, user)).filter((item) => matchesListArgs(item, args) && (!searched || item.label.toLowerCase().includes(searched)));
    return pageConfigPresetItems(items, args);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    return (await savedFilterItems(context, user)).filter((item) => matchesListArgs(item, { ids, excludedIds }));
  },
};
