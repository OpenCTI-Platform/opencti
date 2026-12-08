import { DisseminationListOrdering } from '../../../generated/graphql';
import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../config/conf';
import { ConfigImportMode } from '../../configImport/configImport-types';
import { findAllDisseminationLists, findDisseminationListPaginated } from '../../disseminationList/disseminationList-domain';
import { exportDisseminationList } from '../../disseminationList/disseminationList-export';
import { importDisseminationList } from '../../disseminationList/disseminationList-import';
import type { BasicStoreEntityDisseminationList } from '../../disseminationList/disseminationList-types';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import type { ConfigPresetImporter } from '../import/configPreset-import-types';
import { buildConfigPresetConnection, plannedNamesOf, securityAccessGroup, standardIdListArgs, toAppliedItem, toComputedItem } from './common-configPreset-registry';

export const DISSEMINATION_LISTS_FAMILY_ID = 'disseminationLists';

const disseminationListsArgs = (ids?: string[] | null, excludedIds?: string[] | null) => ({
  orderBy: DisseminationListOrdering.Name,
  ...standardIdListArgs(ids, excludedIds),
});

// The standard id of a dissemination list is random: it is the same in the bundle and on the platform it comes from, not on another one
const toDisseminationListItem = (list: BasicStoreEntityDisseminationList): ConfigPresetItemDefinition => ({
  id: list.standard_id,
  label: list.name,
  translatable: false,
  exporter: async () => exportDisseminationList(list),
});

const disseminationListsImporter: ConfigPresetImporter = {
  // The bundle id cannot be checked against the content: the list is matched by its name, not by its id
  compute: async (context, user, item, plan, mode) => {
    const { name } = item.configuration;
    const label = { label: typeof name === 'string' && name.trim() ? name.trim() : item.id, translatable: false };
    const reservedNames = plannedNamesOf(plan, DISSEMINATION_LISTS_FAMILY_ID);
    return toComputedItem(label, await importDisseminationList(context, user, item.configuration, { mode, dryRun: true, reservedNames }));
  },
  apply: async (context, user, item, computed, mode) => toAppliedItem(await importDisseminationList(context, user, item.configuration, { mode }), computed),
};

// Dissemination lists with their emails, paged and searched through the dissemination list domain. There is no import of a single list on the
// platform, so no partial import: the wizard only. An import matches a list by its name: it overwrites it, or adds a copy of it under a free name.
export const disseminationListsFamily: ConfigPresetFamilyDefinition = {
  importer: disseminationListsImporter,
  importModes: [ConfigImportMode.Overwrite, ConfigImportMode.Copy],
  id: DISSEMINATION_LISTS_FAMILY_ID,
  label: 'Dissemination lists',
  description: 'Dissemination lists and their emails',
  group: securityAccessGroup,
  directory: 'security_access/dissemination_lists',
  requiresEnterpriseEdition: true,
  featureFlag: CONFIG_PRESET_V2_FEATURE_FLAG,
  listItems: async (context, user, args) => {
    const { first, after, search, ids, excludedIds } = args;
    // An empty list of ids is no list: as a filter value it would match every list
    if (ids?.length === 0) {
      return buildConfigPresetConnection(args, [], 0, false);
    }
    const page = await findDisseminationListPaginated(context, user, { first, after, search, ...disseminationListsArgs(ids, excludedIds) });
    const edges = page.edges.map(({ cursor, node }) => ({ cursor, node: toDisseminationListItem(node) }));
    return buildConfigPresetConnection(args, edges, page.pageInfo.globalCount, page.pageInfo.hasNextPage);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    if (ids?.length === 0) {
      return [];
    }
    const lists = await findAllDisseminationLists(context, user, disseminationListsArgs(ids, excludedIds));
    return lists.map(toDisseminationListItem);
  },
};
