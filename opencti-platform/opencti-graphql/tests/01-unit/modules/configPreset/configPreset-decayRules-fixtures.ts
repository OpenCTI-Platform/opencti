import type { BasicStoreEntityDecayRule } from '../../../../src/modules/decayRule/decayRule-types';
import type { BasicStoreEntityDecayExclusionRule } from '../../../../src/modules/decayRule/exclusions/decayExclusionRule-types';

const IP_FILTERS = { mode: 'and', filters: [{ key: ['x_opencti_main_observable_type'], values: ['IPv4-Addr'], operator: 'eq', mode: 'or' }], filterGroups: [] };

export const ipDecayRule = {
  id: 'ip-decay-rule-id',
  internal_id: 'ip-decay-rule-id',
  standard_id: 'decayrule--2b6f1c3e-8d4a-4f5b-9c7e-1a2b3c4d5e6f',
  entity_type: 'DecayRule',
  creator_id: ['creator-secret-id'],
  created_at: '2026-01-01T00:00:00.000Z',
  name: 'IP short lifetime',
  description: 'Fraud IPs live a few days',
  built_in: false,
  active: true,
  order: 5,
  decay_lifetime: 30,
  decay_pound: 0.5,
  decay_points: [60, 40],
  decay_revoke_score: 20,
  decay_filters: JSON.stringify(IP_FILTERS),
} as unknown as BasicStoreEntityDecayRule;

// Every platform has the built-in rules: never exported
export const builtInDecayRule = {
  ...ipDecayRule,
  id: 'built-in-decay-rule-id',
  internal_id: 'built-in-decay-rule-id',
  standard_id: 'decayrule--7e8f9a0b-1c2d-4e3f-8a9b-0c1d2e3f4a5b',
  name: 'Built-in IP',
  built_in: true,
} as unknown as BasicStoreEntityDecayRule;

export const ALL_DECAY_RULES = [ipDecayRule, builtInDecayRule];

export const allowListDecayExclusionRule = {
  id: 'allow-list-decay-exclusion-rule-id',
  internal_id: 'allow-list-decay-exclusion-rule-id',
  standard_id: 'decayexclusionrule--4c5d6e7f-8a9b-4c0d-9e1f-2a3b4c5d6e7f',
  entity_type: 'DecayExclusionRule',
  creator_id: ['creator-secret-id'],
  created_at: '2026-01-01T00:00:00.000Z',
  name: 'Allow-listed indicators',
  description: 'Never decay the allow-listed indicators',
  active: true,
  decay_exclusion_filters: JSON.stringify(IP_FILTERS),
} as unknown as BasicStoreEntityDecayExclusionRule;

export const ALL_DECAY_EXCLUSION_RULES = [allowListDecayExclusionRule];

export const IP_DECAY_FILTERS = IP_FILTERS;
