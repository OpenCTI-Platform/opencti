import { describe, expect, it, vi } from 'vitest';

// The platform runs without CONFIG_PRESET_V2, every other flag being enabled
vi.mock('../../../../src/config/conf', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/config/conf')>();
  return { ...original, isFeatureEnabled: (feature: string) => feature !== original.CONFIG_PRESET_V2_FEATURE_FLAG };
});

import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../../src/config/conf';
import { getConfigPresetFamilies } from '../../../../src/modules/configPreset/configPreset-registry';
import { disseminationListsFamily } from '../../../../src/modules/configPreset/registry/disseminationLists-configPreset-registry';
import { decayExclusionRulesFamily, decayRulesFamily } from '../../../../src/modules/configPreset/registry/decayRules-configPreset-registry';

// The contract of a family behind a flag (neither listed, exported nor imported without it) is tested on one family in configPreset-feature-flag-contract-test
describe('Dissemination lists behind a feature flag', () => {
  it('puts the dissemination lists, the decay rules and the decay exclusion rules behind CONFIG_PRESET_V2', () => {
    expect(disseminationListsFamily.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
    expect(decayRulesFamily.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
    expect(decayExclusionRulesFamily.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  it('is not a family the platform knows without the flag', () => {
    const ids = getConfigPresetFamilies().map(({ id }) => id);
    expect(ids).not.toContain('disseminationLists');
    expect(ids).not.toContain('decayRules');
    expect(ids).not.toContain('decayExclusionRules');
    // The other families are still there, in their order
    expect(ids.slice(ids.indexOf('policies'), ids.indexOf('policies') + 3)).toEqual(['policies', 'emailTemplates', 'labels']);
  });
});
