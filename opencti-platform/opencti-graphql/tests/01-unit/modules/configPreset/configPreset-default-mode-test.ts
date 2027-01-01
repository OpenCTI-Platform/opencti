import { describe, expect, it, vi } from 'vitest';

// Every family is known: the flags are enabled
vi.mock('../../../../src/config/conf', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/config/conf')>()),
  isFeatureEnabled: () => true,
}));

import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { getConfigPresetFamilies } from '../../../../src/modules/configPreset/configPreset-registry';
import { configPresetFamilyDefaultModes, configPresetImportMode, getConfigPresetFamilyDefaultMode } from '../../../../src/modules/configPreset/import/configPreset-import-utils';
import { configPresetPlanKey } from '../../../../src/modules/configPreset/import/configPreset-import-types';

describe('Default import mode of a family', () => {
  it('is COPY for the decay rules and the decay exclusion rules, OVERWRITE for every other family', () => {
    const copies = getConfigPresetFamilies().filter((family) => getConfigPresetFamilyDefaultMode(family) === ConfigImportMode.Copy).map(({ id }) => id);
    expect(copies).toEqual(['decayRules', 'decayExclusionRules']);
  });

  it('is one of the modes the family offers', () => {
    getConfigPresetFamilies().forEach((family) => {
      expect(family.importModes ?? [ConfigImportMode.Overwrite]).toContain(getConfigPresetFamilyDefaultMode(family));
    });
  });

  it('is read once for every family', () => {
    const defaults = configPresetFamilyDefaultModes();
    expect(defaults.get('decayRules')).toBe(ConfigImportMode.Copy);
    expect(defaults.get('decayExclusionRules')).toBe(ConfigImportMode.Copy);
    expect(defaults.get('dashboards')).toBe(ConfigImportMode.Overwrite);
    // A type of a newer platform: its items are ignored anyway
    expect(defaults.get('unknownFamily')).toBeUndefined();
  });

  it('is the mode of an item the user chose none for', () => {
    const defaults = configPresetFamilyDefaultModes();
    const modes = new Map([[configPresetPlanKey('decayRules', 'chosen'), ConfigImportMode.Overwrite]]);
    expect(configPresetImportMode(modes, 'decayRules', 'chosen', defaults.get('decayRules'))).toBe(ConfigImportMode.Overwrite);
    expect(configPresetImportMode(modes, 'decayRules', 'other', defaults.get('decayRules'))).toBe(ConfigImportMode.Copy);
    expect(configPresetImportMode(modes, 'dashboards', 'other', defaults.get('dashboards'))).toBe(ConfigImportMode.Overwrite);
    expect(configPresetImportMode(modes, 'unknownFamily', 'other', defaults.get('unknownFamily'))).toBe(ConfigImportMode.Overwrite);
  });
});
