import { z } from 'zod';
import type { AuthContext, AuthUser } from '../../types/user';
import type { EditInput, FilterGroup } from '../../generated/graphql';
import { isRefusedRequestError } from '../../config/errors';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import {
  CONFIG_IMPORT_UNCHANGED_REASON,
  configImportReasonValue,
  configImportValidationReason,
  freeConfigImportName,
  joinConfigImportReasons,
} from '../configImport/configImport-utils';
import { convertFilterGroupIds } from '../workspace/workspace-utils';

// What the decay rules and the decay exclusion rules share at import: they are matched by their name (their standard id is random),
// and they are always written inactive, whatever their state on the platform they come from.

// At most 512 characters: the name is indexed as a keyword up to there, a longer one could not be found again and would be added at every import
export const DECAY_RULE_NAME_MAX_LENGTH = 512;

// Every rule an import writes is inactive: the user enables it once they have checked it on this platform
export const DECAY_RULE_IMPORTED_INACTIVE_REASON = 'Imported inactive: enable it manually';

// An overwrite of an active rule turns it off: it no longer applies to the new indicators until it is enabled again
export const DECAY_RULE_DEACTIVATED_REASON = 'Overwritten and deactivated: enable it manually';

export const decayRuleNameSchema = z.string().trim()
  .min(2, 'Name must have at least 2 characters')
  .max(DECAY_RULE_NAME_MAX_LENGTH, `Name must have at most ${DECAY_RULE_NAME_MAX_LENGTH} characters`);

// A filter group as the bundle carries it, an object and not the string the platform stores. Only its shape is checked here, at every level: the
// conversion of the ids walks the nested groups and reads the key and the values of each filter, a malformed one would stop the whole import.
// The keys and the operators are checked as the platform checks the filters of a rule it saves (validateDecayFilters)
const decayRuleFilterSchema = z.looseObject({
  key: z.union([z.string(), z.array(z.string())]),
  values: z.array(z.unknown()),
});

export interface DecayRuleFilterGroup {
  mode: string;
  filters: z.infer<typeof decayRuleFilterSchema>[];
  filterGroups: DecayRuleFilterGroup[];
  [key: string]: unknown;
}

export const decayRuleFilterGroupSchema: z.ZodType<DecayRuleFilterGroup> = z.looseObject({
  mode: z.string(),
  filters: z.array(decayRuleFilterSchema),
  get filterGroups() {
    return z.array(decayRuleFilterGroupSchema);
  },
});

// The names the earlier items of the same import (or dry run) take, written or not: the rule of a name is imported once per import.
// An overwrite reserves the name it targets, a copy the name it takes
export interface DecayRuleImportOptions extends ConfigImportOptions {
  reservedNames?: Set<string>;
}

export type DecayRuleImportCode = 'invalid' | 'exists' | 'unchanged' | 'ambiguous' | 'duplicate' | 'name_conflict' | 'built_in';

export type DecayRuleImportResult<TConfiguration> = ConfigImportResult<TConfiguration, DecayRuleImportCode>;

// The filters of a rule as the platform stores them (a JSON string, empty or absent for none), as an object. A string that is not a filter group
// is no filter: the comparison then reports a change, and the import writes the filters of the bundle
export const parseStoredDecayFilters = (stored: string | null | undefined): FilterGroup | null => {
  if (!stored) {
    return null;
  }
  try {
    return JSON.parse(stored) as FilterGroup;
  } catch {
    return null;
  }
};

// The filters of a stored rule with standard ids, for the bundle. An id this platform no longer has is kept as it is
export const exportDecayFilters = async (context: AuthContext, user: AuthUser, stored: string | null | undefined) => {
  const filterGroup = parseStoredDecayFilters(stored);
  if (!filterGroup) {
    return null;
  }
  const exported = structuredClone(filterGroup);
  await convertFilterGroupIds(context, user, exported, 'internal');
  return exported;
};

// The filters of the bundle with the ids of this platform, as the platform stores them. A standard id this platform does not have is kept as it is,
// as for the filters of a dashboard: the rule matches no indicator on it
export const importDecayFilters = async (context: AuthContext, user: AuthUser, filterGroup: Record<string, unknown> | null | undefined) => {
  if (!filterGroup) {
    return null;
  }
  const imported = structuredClone(filterGroup) as unknown as FilterGroup;
  await convertFilterGroupIds(context, user, imported, 'stix');
  return JSON.stringify(imported);
};

export interface StoredDecayRuleLike {
  id: string;
  name: string;
  active: boolean;
  built_in?: boolean;
}

// How a family of rules is read and written: the import itself is the same for both
export interface DecayRuleImportDefinition<TConfiguration extends { name: string }, TStored extends StoredDecayRuleLike> {
  // The kind of rule in the reasons: "Decay rule", "Decay exclusion rule"
  kind: string;
  schema: z.ZodType<TConfiguration>;
  findByName: (context: AuthContext, user: AuthUser, name: string) => Promise<TStored[]>;
  // The filters of the configuration with the ids of this platform, as stored, before anything is decided
  storedFilters: (context: AuthContext, user: AuthUser, data: TConfiguration) => Promise<string | null>;
  // Checks the filters as the platform checks the ones of a rule it saves: throws a functional error when they are not valid
  validateFilters: (context: AuthContext, user: AuthUser, filters: string | null) => Promise<void>;
  add: (context: AuthContext, user: AuthUser, data: TConfiguration, name: string, filters: string | null) => Promise<unknown>;
  // The fields an overwrite writes on an existing rule, its state left aside
  changes: (data: TConfiguration, filters: string | null, existing: TStored) => EditInput[];
  patch: (context: AuthContext, user: AuthUser, id: string, input: EditInput[]) => Promise<unknown>;
}

const refused = <TConfiguration>(
  status: 'failed' | 'skipped',
  code: DecayRuleImportCode,
  reason: string,
  exists: boolean,
  configuration?: TConfiguration,
): DecayRuleImportResult<TConfiguration> => ({ status, code, reason, exists, configuration });

// The one place where a rule is imported: validates, finds the rule by its name and writes it, always inactive. A refusal is a result, not an error.
// A dry run decides the same result and writes nothing, its filters checked as the write would check them.
// Overwrite patches the rule that has the name, else creates it; a built-in rule is never changed, and a name that several rules have is refused,
// the platform cannot tell which one the import means. Copy creates the rule under a free name (`name (1)`, ...), whether the name is taken or not.
// A name that an earlier item of the same import already took is a duplicate: refused, as the later item would overwrite the rule of the earlier one.
// The state of the rule is not compared: an existing rule that only differs by it is unchanged, and keeps its state
export const importDecayRuleLike = async <TConfiguration extends { name: string }, TStored extends StoredDecayRuleLike>(
  context: AuthContext,
  user: AuthUser,
  definition: DecayRuleImportDefinition<TConfiguration, TStored>,
  configuration: unknown,
  { mode, dryRun = false, reservedNames }: DecayRuleImportOptions,
): Promise<DecayRuleImportResult<TConfiguration>> => {
  const parsed = definition.schema.safeParse(configuration);
  if (!parsed.success) {
    return refused('failed', 'invalid', configImportValidationReason(parsed.error), false);
  }
  const { data } = parsed;
  // The filters are converted and checked before anything else: a rule with invalid filters is refused in every mode, as on its creation.
  // What the platform refuses (a business error) is a refusal of the item, any other error stops the import as for any family
  let filters: string | null;
  try {
    filters = await definition.storedFilters(context, user, data);
    if (dryRun) {
      await definition.validateFilters(context, user, filters);
    }
  } catch (err) {
    if (isRefusedRequestError(err)) {
      return refused('failed', 'invalid', configImportReasonValue(`filters: ${(err as Error).message}`), false, data);
    }
    throw err;
  }
  const write = async (action: () => Promise<unknown>) => {
    try {
      await action();
      return undefined;
    } catch (err) {
      if (isRefusedRequestError(err)) {
        return refused<TConfiguration>('failed', 'invalid', configImportReasonValue((err as Error).message), false, data);
      }
      throw err;
    }
  };
  if (mode === ConfigImportMode.Copy) {
    const sameName = await definition.findByName(context, user, data.name);
    // The name of the configuration is read once: the first candidate of a copy is that name
    const isTaken = async (candidate: string) => {
      if (reservedNames?.has(candidate)) {
        return true;
      }
      return (candidate === data.name ? sameName : await definition.findByName(context, user, candidate)).length > 0;
    };
    const name = await freeConfigImportName(data.name, isTaken, { maxLength: DECAY_RULE_NAME_MAX_LENGTH });
    if (!name) {
      return refused('failed', 'name_conflict', `${definition.kind} name already exists`, sameName.length > 0, data);
    }
    if (dryRun) {
      reservedNames?.add(name);
    } else {
      const failure = await write(() => definition.add(context, user, data, name, filters));
      if (failure) {
        return { ...failure, exists: sameName.length > 0 };
      }
    }
    // The reason is the name decided by the dry run, with the names the earlier items reserved. The real import has no reservation and reads the platform:
    // if an earlier item failed, the copy can get another name than the one announced
    const renamed = name === data.name ? undefined : `Added as "${configImportReasonValue(name)}"`;
    return { status: 'created', exists: sameName.length > 0, configuration: data, reason: joinConfigImportReasons([renamed, DECAY_RULE_IMPORTED_INACTIVE_REASON]) };
  }
  if (reservedNames?.has(data.name)) {
    // exists is false: the clash is with an earlier item of the bundle, not with a rule of the platform
    return refused('failed', 'duplicate', `Another ${definition.kind.toLowerCase()} of the bundle has this name`, false, data);
  }
  if (dryRun) {
    reservedNames?.add(data.name);
  }
  const sameName = await definition.findByName(context, user, data.name);
  if (sameName.length > 1) {
    return refused('failed', 'ambiguous', `Several ${definition.kind.toLowerCase()}s have this name`, true, data);
  }
  const [existing] = sameName;
  if (!existing) {
    if (!dryRun) {
      const failure = await write(() => definition.add(context, user, data, data.name, filters));
      if (failure) {
        return failure;
      }
    }
    return { status: 'created', exists: false, configuration: data, reason: DECAY_RULE_IMPORTED_INACTIVE_REASON };
  }
  if (mode === ConfigImportMode.Add) {
    return refused('failed', 'exists', `${definition.kind} already exists`, true, data);
  }
  if (existing.built_in) {
    return refused('failed', 'built_in', `A built-in ${definition.kind.toLowerCase()} cannot be overwritten`, true, data);
  }
  const changes = definition.changes(data, filters, existing);
  if (changes.length === 0) {
    return refused('skipped', 'unchanged', CONFIG_IMPORT_UNCHANGED_REASON, true, data);
  }
  if (!dryRun) {
    const input = existing.active ? [...changes, { key: 'active', value: [false] }] : changes;
    const failure = await write(() => definition.patch(context, user, existing.id, input));
    if (failure) {
      return { ...failure, exists: true };
    }
  }
  return { status: 'overwritten', exists: true, configuration: data, reason: existing.active ? DECAY_RULE_DEACTIVATED_REASON : DECAY_RULE_IMPORTED_INACTIVE_REASON };
};
