import type { AuthContext, AuthUser } from '../../../types/user';
import { exportDecayFilters } from '../decayRule-import-utils';
import type { DecayExclusionRuleImportConfiguration } from './decayExclusionRule-import-schema';
import type { BasicStoreEntityDecayExclusionRule } from './decayExclusionRule-types';

// A decay exclusion rule in the import format, so the import takes the export back as is. Its state (active) is not exported: an imported rule is
// always inactive. A rule without description exports an empty one: the import clears the description of the rule it overwrites with an empty value
export const exportDecayExclusionRule = async (
  context: AuthContext,
  user: AuthUser,
  rule: BasicStoreEntityDecayExclusionRule,
): Promise<DecayExclusionRuleImportConfiguration> => ({
  name: rule.name,
  description: rule.description ?? '',
  // A rule always has filters: an empty group stands for a stored value that cannot be read
  decay_exclusion_filters: (await exportDecayFilters(context, user, rule.decay_exclusion_filters)
    ?? { mode: 'and', filters: [], filterGroups: [] }) as DecayExclusionRuleImportConfiguration['decay_exclusion_filters'],
});
