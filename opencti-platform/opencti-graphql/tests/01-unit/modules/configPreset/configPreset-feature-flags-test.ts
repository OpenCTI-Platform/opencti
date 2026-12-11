import { describe, expect, it, vi } from 'vitest';

// The platform runs without CONFIG_PRESET_V2, every other flag being enabled: the registry is built once, when it is loaded
vi.mock('../../../../src/config/conf', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../src/config/conf')>();
  return { ...original, isFeatureEnabled: (feature: string) => feature !== original.CONFIG_PRESET_V2_FEATURE_FLAG };
});

import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../../src/config/conf';
import { CONFIG_PRESET_FAMILIES } from '../../../../src/modules/configPreset/configPreset-registry';
import { disseminationListsFamily } from '../../../../src/modules/configPreset/registry/disseminationLists-configPreset-registry';

describe('Config preset families behind a feature flag', () => {
  it('puts the dissemination lists behind CONFIG_PRESET_V2', () => {
    expect(disseminationListsFamily.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  it('does not register a family whose flag is disabled: it is neither exported nor imported', () => {
    const ids = CONFIG_PRESET_FAMILIES.map(({ id }) => id);
    expect(ids).not.toContain('disseminationLists');
    expect(CONFIG_PRESET_FAMILIES.every((family) => !family.featureFlag)).toBe(true);
    // The other families are still there, in their order
    expect(ids.slice(ids.indexOf('policies'), ids.indexOf('policies') + 3)).toEqual(['policies', 'emailTemplates', 'labels']);
  });
});
