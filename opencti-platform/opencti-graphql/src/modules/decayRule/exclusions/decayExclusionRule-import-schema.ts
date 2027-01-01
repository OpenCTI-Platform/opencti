import { z } from 'zod';
import { decayRuleFilterGroupSchema, decayRuleNameSchema } from '../decayRule-import-utils';

// The rules of a decay exclusion rule to import, whatever the source (a configuration preset): the ones of the decayExclusionRuleAdd mutation,
// strict, unknown keys are rejected. The values are trimmed, as the engine trims every string it stores. The name is the identity of the rule at import.
// The state of the rule (active) is not part of it: an imported rule is always inactive
export const decayExclusionRuleImportSchema = z.strictObject({
  // The standard id of a decay exclusion rule is random: it is not part of the configuration
  name: decayRuleNameSchema,
  // Absent or null: a new rule has none, an existing one keeps its own
  description: z.string().trim().nullable().optional(),
  // The indicators the rule excludes from the decay, with standard ids: required, as on the creation of a rule
  decay_exclusion_filters: decayRuleFilterGroupSchema,
});

export type DecayExclusionRuleImportConfiguration = z.infer<typeof decayExclusionRuleImportSchema>;
