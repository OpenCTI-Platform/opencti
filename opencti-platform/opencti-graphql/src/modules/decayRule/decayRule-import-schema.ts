import { z } from 'zod';
import { decayRuleFilterGroupSchema, decayRuleNameSchema } from './decayRule-import-utils';

// The rules of a decay rule to import, whatever the source (a configuration preset): the ones of the decayRuleAdd mutation, strict, unknown keys
// are rejected. The values are trimmed, as the engine trims every string it stores. The name is the identity of the rule at import.
// The state of the rule (active) is not part of it: an imported rule is always inactive
export const decayRuleImportSchema = z.strictObject({
  // The standard id of a decay rule is random: it is not part of the configuration
  name: decayRuleNameSchema,
  // Absent or null: a new rule has none, an existing one keeps its own
  description: z.string().trim().nullable().optional(),
  // The priority of the rule: kept as it is, two rules may have the same
  order: z.number().int(),
  decay_lifetime: z.number().int(),
  decay_pound: z.number(),
  // Absent or null: a new rule has none, an existing one keeps its own
  decay_points: z.array(z.number().int()).nullable().optional(),
  decay_revoke_score: z.number().int(),
  // The indicators the rule applies to, with standard ids. Null: every indicator
  decay_filters: decayRuleFilterGroupSchema.nullable(),
});

export type DecayRuleImportConfiguration = z.infer<typeof decayRuleImportSchema>;
