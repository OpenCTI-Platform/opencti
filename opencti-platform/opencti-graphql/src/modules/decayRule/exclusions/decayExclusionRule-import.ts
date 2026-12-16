import { equals } from 'ramda';
import type { AuthContext, AuthUser } from '../../../types/user';
import type { EditInput } from '../../../generated/graphql';
import { validateDecayFilters } from '../decayRule-domain';
import { type DecayRuleImportDefinition, type DecayRuleImportOptions, importDecayFilters, importDecayRuleLike, parseStoredDecayFilters } from '../decayRule-import-utils';
import { addDecayExclusionRule, fieldPatchDecayExclusionRule, findDecayExclusionRulesByName } from './decayExclusionRule-domain';
import { type DecayExclusionRuleImportConfiguration, decayExclusionRuleImportSchema } from './decayExclusionRule-import-schema';
import type { BasicStoreEntityDecayExclusionRule } from './decayExclusionRule-types';

// The fields an import writes on an existing rule, its state left aside. A description that is null or absent leaves the one of the rule untouched.
// The filters are compared as objects, with the ids of this platform
const decayExclusionRuleChanges = (data: DecayExclusionRuleImportConfiguration, filters: string | null, existing: BasicStoreEntityDecayExclusionRule): EditInput[] => {
  const changes: EditInput[] = [];
  if (data.description !== undefined && data.description !== null && data.description !== (existing.description ?? '')) {
    changes.push({ key: 'description', value: [data.description] });
  }
  if (!equals(parseStoredDecayFilters(filters), parseStoredDecayFilters(existing.decay_exclusion_filters))) {
    changes.push({ key: 'decay_exclusion_filters', value: [filters] });
  }
  return changes;
};

const decayExclusionRuleImportDefinition: DecayRuleImportDefinition<DecayExclusionRuleImportConfiguration, BasicStoreEntityDecayExclusionRule> = {
  kind: 'Decay exclusion rule',
  schema: decayExclusionRuleImportSchema,
  findByName: findDecayExclusionRulesByName,
  storedFilters: (context, user, data) => importDecayFilters(context, user, data.decay_exclusion_filters),
  validateFilters: validateDecayFilters,
  add: (context, user, data, name, filters) => addDecayExclusionRule(context, user, {
    name,
    description: data.description ?? undefined,
    decay_exclusion_filters: filters as string,
    active: false,
  }),
  changes: decayExclusionRuleChanges,
  patch: fieldPatchDecayExclusionRule,
};

// The one place where a decay exclusion rule is imported from a configuration bundle (see importDecayRuleLike)
export const importDecayExclusionRule = (context: AuthContext, user: AuthUser, configuration: unknown, options: DecayRuleImportOptions) => {
  return importDecayRuleLike(context, user, decayExclusionRuleImportDefinition, configuration, options);
};
