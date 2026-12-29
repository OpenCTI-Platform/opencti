import * as R from 'ramda';
import type { AuthContext, AuthUser } from '../../types/user';
import type { FilterGroup, MemberAccessInput } from '../../generated/graphql';
import { KNOWLEDGE_KNSHAREFILTERS } from '../../utils/access';
import { editAuthorizedMembers, sanitizeAuthorizedMembers } from '../../utils/authorizedMembers';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import {
  CONFIG_IMPORT_UNCHANGED_REASON,
  configImportReasonValue,
  configImportRefusal,
  configImportValidationReason,
  freeConfigImportName,
  joinConfigImportReasons,
} from '../configImport/configImport-utils';
import { CONFIG_IMPORT_MEMBERS_NOT_FOUND_REASON, membersKeptByOverwrite, resolveConfigImportMembers } from '../configImport/configImport-members';
import { containsDashboardVariableToken } from '../dashboard/dashboard-variables-resolution';
import { convertFilterGroupIds } from '../workspace/workspace-utils';
import { addSavedFilter, fieldPatchSavedFilter, findSavedFiltersByNameAndScope } from './savedFilter-domain';
import { SAVED_FILTER_NAME_MAX_LENGTH, type SavedFilterImportConfiguration, savedFilterImportSchema } from './savedFilter-import-schema';
import { ENTITY_TYPE_SAVED_FILTER, type BasicStoreEntitySavedFilter } from './savedFilter-types';

export interface SavedFilterImportOptions extends ConfigImportOptions {
  // The keys (scope and name) the earlier items of the same dry run take
  reservedNames?: Set<string>;
  // The keys (scope and name) of the earlier items of the bundle, whatever the name they take: two items of a key are a duplicate in every mode
  bundleKeys?: Set<string>;
  // The standard ids the earlier items of a dry run create: found by the real import
  plannedIds?: Set<string>;
  // A group imported as a copy: the standard id of its copy, by the standard id of the bundle
  targets?: Map<string, string | null>;
}

export type SavedFilterImportCode = 'invalid' | 'exists' | 'unchanged' | 'ambiguous' | 'duplicate' | 'name_conflict';

export type SavedFilterImportResult = ConfigImportResult<SavedFilterImportConfiguration, SavedFilterImportCode>;

export const SAVED_FILTER_VALUES_NOT_FOUND_REASON = 'Filter values not found, kept as they are';
export const SAVED_FILTER_MEMBERS_NOT_FOUND_REASON = CONFIG_IMPORT_MEMBERS_NOT_FOUND_REASON;

const listReason = (prefix: string, values: string[]) => (values.length > 0 ? `${prefix}: ${configImportReasonValue(values.join(', '))}` : undefined);

const reservedKey = (scope: string, name: string) => `${scope}/${name}`;

const resolveMembers = (context: AuthContext, data: SavedFilterImportConfiguration, options: SavedFilterImportOptions) => {
  return resolveConfigImportMembers(context, data.authorized_members, options);
};

// The filter values by internal id. A value the platform does not have stays as it is, and is reported (an entity planned by an earlier item is not)
const resolveFilters = async (context: AuthContext, user: AuthUser, data: SavedFilterImportConfiguration, { plannedIds }: SavedFilterImportOptions) => {
  const filters = R.clone(data.filters) as FilterGroup;
  const { unresolvedIds } = await convertFilterGroupIds(context, user, filters, 'stix');
  return { filters, missing: unresolvedIds.filter((id) => !plannedIds?.has(id)) };
};

const sameFilters = (stored: string, filters: FilterGroup) => {
  try {
    return R.equals(JSON.parse(stored), JSON.parse(JSON.stringify(filters)));
  } catch {
    return false;
  }
};

const memberKey = (member: MemberAccessInput) => `${member.id}:${member.access_right}:${[...(member.groups_restriction_ids ?? [])].sort().join(',')}`;

// The members an overwrite writes: the ones of the bundle, and the users of the saved filter (its creator first), which a bundle never carries
const overwrittenMembers = async (context: AuthContext, existing: BasicStoreEntitySavedFilter, members: MemberAccessInput[]) => {
  const current = existing.restricted_members ?? [];
  const kept = await membersKeptByOverwrite(context, current);
  const toInput = ({ id, access_right, groups_restriction_ids }: MemberAccessInput) => ({
    id,
    access_right,
    ...(groups_restriction_ids && groups_restriction_ids.length > 0 ? { groups_restriction_ids: [...groups_restriction_ids] } : {}),
  });
  const next = sanitizeAuthorizedMembers([...kept, ...members].map(toInput));
  const changed = !R.equals(new Set(current.map(memberKey)), new Set(next.map(memberKey)));
  return { next, changed };
};

// The one place where a saved filter is imported from a configuration bundle: validates, finds the saved filter by its name in its scope and writes it.
// A refusal is a result, not an error; a dry run decides the same result and writes nothing. The importing user owns what it creates.
// Overwrite patches the saved filter of that name and scope, else creates it; several of them are refused, the platform cannot tell which one the
// import means. Copy creates it under a free name in its scope. Two items of the bundle with the same name and scope are a duplicate.
export const importSavedFilter = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  options: SavedFilterImportOptions,
): Promise<SavedFilterImportResult> => {
  const { mode, dryRun = false, reservedNames, bundleKeys } = options;
  // A saved filter is live, as its creation is
  const liveContext = { ...context, draft_context: '' };
  const parsed = savedFilterImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return configImportRefusal('failed', 'invalid', configImportValidationReason(parsed.error), false);
  }
  const { data } = parsed;
  if (containsDashboardVariableToken(JSON.stringify(data.filters))) {
    return configImportRefusal('failed', 'invalid', 'Dashboard variables cannot be used in a saved filter', false, data);
  }
  const key = reservedKey(data.scope, data.name);
  if (bundleKeys?.has(key)) {
    return configImportRefusal('failed', 'duplicate', 'Another saved filter of the bundle has this name', false, data);
  }
  bundleKeys?.add(key);
  const { filters, missing: missingValues } = await resolveFilters(liveContext, user, data, options);
  const { members, missing: missingMembers } = await resolveMembers(liveContext, data, options);
  const reasons = [listReason(SAVED_FILTER_VALUES_NOT_FOUND_REASON, missingValues), listReason(SAVED_FILTER_MEMBERS_NOT_FOUND_REASON, missingMembers)];
  const create = (name: string) => addSavedFilter(liveContext, user, { name, scope: data.scope, filters: JSON.stringify(filters), authorized_members: members });
  const sameName = await findSavedFiltersByNameAndScope(liveContext, user, data.name, data.scope);

  if (mode === ConfigImportMode.Copy) {
    const isTaken = async (candidate: string) => {
      if (reservedNames?.has(reservedKey(data.scope, candidate))) {
        return true;
      }
      return (candidate === data.name ? sameName : await findSavedFiltersByNameAndScope(liveContext, user, candidate, data.scope)).length > 0;
    };
    const name = await freeConfigImportName(data.name, isTaken, { maxLength: SAVED_FILTER_NAME_MAX_LENGTH });
    if (!name) {
      return configImportRefusal('failed', 'name_conflict', 'Saved filter name already exists', sameName.length > 0, data);
    }
    if (dryRun) {
      reservedNames?.add(reservedKey(data.scope, name));
    } else {
      await create(name);
    }
    const copyReason = name === data.name ? undefined : `Added as "${configImportReasonValue(name)}"`;
    return { status: 'created', exists: sameName.length > 0, configuration: data, reason: joinConfigImportReasons([copyReason, ...reasons]) };
  }

  if (reservedNames?.has(reservedKey(data.scope, data.name))) {
    return configImportRefusal('failed', 'duplicate', 'Another saved filter of the bundle has this name', false, data);
  }
  if (dryRun) {
    reservedNames?.add(reservedKey(data.scope, data.name));
  }
  if (sameName.length > 1) {
    return configImportRefusal('failed', 'ambiguous', 'Several saved filters have this name', true, data);
  }
  const [existing] = sameName;
  if (!existing) {
    if (!dryRun) {
      await create(data.name);
    }
    return { status: 'created', exists: false, configuration: data, reason: joinConfigImportReasons(reasons) };
  }
  if (mode === ConfigImportMode.Add) {
    return configImportRefusal('failed', 'exists', 'Saved filter already exists', true, data);
  }
  const filtersChanged = !sameFilters(existing.filters, filters);
  const { next, changed: membersChanged } = await overwrittenMembers(liveContext, existing, members);
  if (!filtersChanged && !membersChanged) {
    return configImportRefusal('skipped', 'unchanged', joinConfigImportReasons([CONFIG_IMPORT_UNCHANGED_REASON, ...reasons]) as string, true, data);
  }
  if (!dryRun) {
    if (filtersChanged) {
      await fieldPatchSavedFilter(liveContext, user, { id: existing.id, input: [{ key: 'filters', value: [JSON.stringify(filters)] }] });
    }
    if (membersChanged) {
      await editAuthorizedMembers(liveContext, user, {
        entityId: existing.id,
        input: next,
        requiredCapabilities: [KNOWLEDGE_KNSHAREFILTERS],
        entityType: ENTITY_TYPE_SAVED_FILTER,
      });
    }
  }
  return { status: 'overwritten', exists: true, configuration: data, reason: joinConfigImportReasons(reasons) };
};
