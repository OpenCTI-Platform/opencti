import { equals } from 'ramda';
import type { AuthContext, AuthUser } from '../../types/user';
import type { EditInput } from '../../generated/graphql';
import { addDecayRule, fieldPatchDecayRule, findDecayRulesByName, validateDecayFilters } from './decayRule-domain';
import { type DecayRuleImportConfiguration, decayRuleImportSchema } from './decayRule-import-schema';
import { type DecayRuleImportDefinition, type DecayRuleImportOptions, importDecayFilters, importDecayRuleLike, parseStoredDecayFilters } from './decayRule-import-utils';
import type { BasicStoreEntityDecayRule } from './decayRule-types';

// The reaction points as the platform stores them (addDecayRule, fieldPatchDecayRule): sorted then reversed, without the negative ones.
// The bundle ones are compared the same way, else a rule would be overwritten at every import
const storedDecayPoints = (points: number[]) => [...points].sort().reverse().filter((point) => point >= 0);

// The fields an import writes on an existing rule, its state left aside. A description or reaction points that are null or absent leave the ones
// of the rule untouched. The filters are compared as objects, with the ids of this platform
const decayRuleChanges = (data: DecayRuleImportConfiguration, filters: string | null, existing: BasicStoreEntityDecayRule): EditInput[] => {
  const changes: EditInput[] = [];
  const existingDescription = (existing as { description?: string | null }).description ?? '';
  if (data.description !== undefined && data.description !== null && data.description !== existingDescription) {
    changes.push({ key: 'description', value: [data.description] });
  }
  (['order', 'decay_lifetime', 'decay_pound', 'decay_revoke_score'] as const).forEach((key) => {
    if (data[key] !== existing[key]) {
      changes.push({ key, value: [data[key]] });
    }
  });
  if (data.decay_points !== undefined && data.decay_points !== null && !equals(storedDecayPoints(data.decay_points), existing.decay_points ?? [])) {
    changes.push({ key: 'decay_points', value: data.decay_points });
  }
  if (!equals(parseStoredDecayFilters(filters), parseStoredDecayFilters(existing.decay_filters))) {
    // No filters: the rule applies to every indicator, as one created without filters
    changes.push({ key: 'decay_filters', value: [filters ?? ''] });
  }
  return changes;
};

const decayRuleImportDefinition: DecayRuleImportDefinition<DecayRuleImportConfiguration, BasicStoreEntityDecayRule> = {
  kind: 'Decay rule',
  schema: decayRuleImportSchema,
  findByName: findDecayRulesByName,
  storedFilters: (context, user, data) => importDecayFilters(context, user, data.decay_filters),
  validateFilters: validateDecayFilters,
  add: (context, user, data, name, filters) => addDecayRule(context, user, {
    name,
    description: data.description ?? undefined,
    order: data.order,
    active: false,
    decay_lifetime: data.decay_lifetime,
    decay_pound: data.decay_pound,
    decay_points: data.decay_points ? [...data.decay_points] : undefined,
    decay_revoke_score: data.decay_revoke_score,
    decay_filters: filters ?? undefined,
  }),
  changes: decayRuleChanges,
  patch: fieldPatchDecayRule,
};

// The one place where a decay rule is imported from a configuration bundle (see importDecayRuleLike). The built-in rules are never exported:
// a rule of the bundle that has the name of one is imported as a copy, or refused by an overwrite
export const importDecayRule = (context: AuthContext, user: AuthUser, configuration: unknown, options: DecayRuleImportOptions) => {
  return importDecayRuleLike(context, user, decayRuleImportDefinition, configuration, options);
};
