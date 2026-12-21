import { type Filter, FilterMode, FilterOperator, OrderingMode } from '../../../generated/graphql';
import type { AuthContext, AuthUser } from '../../../types/user';
import { buildPaginationFromEdges } from '../../../database/utils';
import { FunctionalError } from '../../../config/errors';
import type { ConfigImportResult } from '../../configImport/configImport-types';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition, ConfigPresetListItemsArgs } from '../configPreset-types';
import type {
  ConfigPresetAppliedItem,
  ConfigPresetBundleItem,
  ConfigPresetComputedItem,
  ConfigPresetImportField,
  ConfigPresetImportPlan,
} from '../import/configPreset-import-types';

// Export groups of the spec table; a group is added with its first category
export const platformSettingsGroup = { id: 'platformSettings', label: 'Platform settings' };
export const dataModelGroup = { id: 'dataModel', label: 'Data model' };
export const securityAccessGroup = { id: 'securityAccess', label: 'Security & Access' };
export const taxonomyGroup = { id: 'taxonomy', label: 'Taxonomy' };
export const customizationGroup = { id: 'customization', label: 'Customization' };
export const integrationsGroup = { id: 'integrations', label: 'Integrations' };
export const automationRulesGroup = { id: 'automationRules', label: 'Automation & Rules' };
export const dashboardsGroup = { id: 'dashboards', label: 'Dashboards' };

// The families the items of another family depend on (the roles of a group, the default theme of the platform):
// their ids are shared here, so that registries do not import each other
export const ROLES_FAMILY_ID = 'roles';
export const MARKINGS_FAMILY_ID = 'markings';
export const BRANDING_FAMILY_ID = 'branding';

// The names the earlier items of a dry run would take, by plan and by family (two families do not write their names the same way): an importer
// that matches its items by name reserves them here, so that the plan of the engine does not have to know about the families that need it
const plannedNames = new WeakMap<ConfigPresetImportPlan, Map<string, Set<string>>>();
export const plannedNamesOf = (plan: ConfigPresetImportPlan, familyId: string) => {
  const byFamily = plannedNames.get(plan) ?? new Map<string, Set<string>>();
  plannedNames.set(plan, byFamily);
  const names = byFamily.get(familyId) ?? new Set<string>();
  byFamily.set(familyId, names);
  return names;
};

// The search does not apply to static items: their label is a source string the UI translates,
// so a match on it would not be the text the user sees. They are always listed.
export const matchesListArgs = (item: ConfigPresetItemDefinition, { ids, excludedIds }: ConfigPresetListItemsArgs) => {
  return (!ids || ids.includes(item.id)) && !(excludedIds ?? []).includes(item.id);
};

// The listing arguments of a family whose items are entities found by standard id: the ids listed, without the excluded ones,
// after the filters of the family (a family adds its ordering, whose enum is its own)
export const standardIdListArgs = (ids?: string[] | null, excludedIds?: string[] | null, filters: Filter[] = []) => ({
  orderMode: OrderingMode.Asc,
  filters: {
    mode: FilterMode.And,
    filters: [
      ...filters,
      ...(ids ? [{ key: ['standard_id'], values: ids }] : []),
      ...(excludedIds && excludedIds.length > 0 ? [{ key: ['standard_id'], values: excludedIds, operator: FilterOperator.NotEq }] : []),
    ],
    filterGroups: [],
  },
});

// The bundle id of an item named by its entity (a role, a group) is the standard id the platform computes from the name.
// A consistency check between the item and its payload, not a rule of the module: an item whose id is another one is failed.
// A blank name is left to the validation of the module, the standard id is not computed from it
export const namedItemIdentity = (item: ConfigPresetBundleItem, standardIdOf: (name: string) => string, mismatchReason: string) => {
  const { name } = item.configuration;
  const validName = typeof name === 'string' && name.trim() ? name : undefined;
  const label = { label: validName ?? item.id, translatable: false };
  const failed: ConfigPresetComputedItem | undefined = validName !== undefined && standardIdOf(validName) !== item.id
    ? { ...label, exists: false, conflict: false, status: 'failed', reason: mismatchReason }
    : undefined;
  return { label, failed };
};

// A connection of the edges of a page, whose next page is known by the caller (the cursor of a static item is its id)
export const buildConfigPresetConnection = <T>(
  { first, after }: ConfigPresetListItemsArgs,
  edges: { node: T; cursor: string }[],
  globalCount: number,
  hasNextPage: boolean,
) => {
  const connection = buildPaginationFromEdges(first ?? undefined, after, edges, globalCount);
  return { ...connection, pageInfo: { ...connection.pageInfo, hasNextPage } };
};

// A page of items that are all in memory, paged on their ids (the cursor of an item is its id)
export const pageConfigPresetItems = (items: ConfigPresetItemDefinition[], args: ConfigPresetListItemsArgs) => {
  const start = args.after ? items.findIndex((item) => item.id === args.after) + 1 : 0;
  const page = args.first ? items.slice(start, start + args.first) : items.slice(start);
  return buildConfigPresetConnection(args, page.map((node) => ({ node, cursor: node.id })), items.length, start + page.length < items.length);
};

// A category of static items (one for a singleton), paged on their ids
export const staticFamily = (
  family: Pick<ConfigPresetFamilyDefinition, 'id' | 'label' | 'description' | 'group' | 'directory'>,
  getItems: (context: AuthContext, user: AuthUser) => Promise<ConfigPresetItemDefinition[]>,
): ConfigPresetFamilyDefinition => ({
  ...family,
  listItems: async (context, user, args) => {
    return pageConfigPresetItems((await getItems(context, user)).filter((item) => matchesListArgs(item, args)), args);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    return (await getItems(context, user)).filter((item) => matchesListArgs(item, { ids, excludedIds }));
  },
});

// What an importer reports of an item a module has decided (a dry run): the result of the module with the label, and the fields of the preview when it shows some
export const toComputedItem = (
  label: Pick<ConfigPresetComputedItem, 'label' | 'translatable'>,
  result: ConfigImportResult,
  fields?: ConfigPresetImportField[],
): ConfigPresetComputedItem => ({ ...label, exists: result.exists, conflict: result.exists, status: result.status, reason: result.reason, code: result.code, fields });

// A family whose bundle id is the standard id of its content: the item fails when its id is not the one of its values.
// A blank or missing value has no standard id (deriving it throws and would abort the preview): no mismatch is reported,
// the module refuses the item as invalid
export const checkStandardId = (
  item: ConfigPresetBundleItem,
  label: Pick<ConfigPresetComputedItem, 'label' | 'translatable'>,
  values: unknown[],
  getStandardId: (values: string[]) => string,
  reason: string,
): ConfigPresetComputedItem | undefined => {
  if (!values.every((value): value is string => typeof value === 'string' && value.trim() !== '') || getStandardId(values) === item.id) {
    return undefined;
  }
  return { ...label, exists: false, conflict: false, status: 'failed', reason };
};

export const toIsEnabled = (value: unknown) => (typeof value === 'boolean' ? value : null);

// What an importer returns once a module has written an item: a failure is an error that makes the item failed,
// and a status other than the computed one is reported
export const toAppliedStatus = (result: ConfigImportResult, computed: ConfigPresetComputedItem) => {
  if (result.status === 'failed') {
    throw FunctionalError(result.reason ?? 'Item cannot be imported');
  }
  return result.status === computed.status ? undefined : result.status;
};

// The same, with the reason of the module when the status or the reason differs: the one of compute described what was expected.
// The status can stay while the reason changes: a copy computed as "Added as "SOC (2)"" is added as "SOC (1)" when an earlier item failed to write
export const toAppliedItem = (result: ConfigImportResult, computed: ConfigPresetComputedItem): ConfigPresetAppliedItem | undefined => {
  const status = toAppliedStatus(result, computed);
  if (status || result.reason !== computed.reason) {
    return { status: result.status, reason: result.reason };
  }
  return undefined;
};
