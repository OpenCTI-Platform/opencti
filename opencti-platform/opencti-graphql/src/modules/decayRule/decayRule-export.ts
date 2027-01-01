import type { AuthContext, AuthUser } from '../../types/user';
import type { DecayRuleImportConfiguration } from './decayRule-import-schema';
import { exportDecayFilters } from './decayRule-import-utils';
import type { BasicStoreEntityDecayRule } from './decayRule-types';

// A decay rule in the import format, so the import takes the export back as is. Its state (active) is not exported: an imported rule is always
// inactive. A rule without description exports an empty one: the import clears the description of the rule it overwrites with an empty value
// (an absent one leaves it), so the export imports back as is
export const exportDecayRule = async (context: AuthContext, user: AuthUser, rule: BasicStoreEntityDecayRule): Promise<DecayRuleImportConfiguration> => ({
  name: rule.name,
  description: (rule as { description?: string | null }).description ?? '',
  order: rule.order,
  decay_lifetime: rule.decay_lifetime,
  decay_pound: rule.decay_pound,
  decay_points: [...(rule.decay_points ?? [])],
  decay_revoke_score: rule.decay_revoke_score,
  decay_filters: await exportDecayFilters(context, user, rule.decay_filters) as DecayRuleImportConfiguration['decay_filters'],
});
