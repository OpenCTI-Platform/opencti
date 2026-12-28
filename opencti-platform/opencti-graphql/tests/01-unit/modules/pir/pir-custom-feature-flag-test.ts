import { beforeEach, describe, expect, it, vi } from 'vitest';

// The enabled flags are read once, when the configuration module loads: the check itself is replaced
const { enabledFeatures } = vi.hoisted(() => ({ enabledFeatures: { flags: [] as string[] } }));
vi.mock('../../../../src/config/conf', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/config/conf')>()),
  isFeatureEnabled: vi.fn((feature: string) => enabledFeatures.flags.includes(feature)),
}));
vi.mock('../../../../src/enterprise-edition/ee', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/enterprise-edition/ee')>()),
  checkEnterpriseEdition: vi.fn(),
}));
// The creation stops at the validation of the criteria: what comes after is not what is tested here
vi.mock('../../../../src/modules/pir/pir-validation', () => ({
  validatePirCriteria: vi.fn().mockRejectedValue(new Error('criteria validation reached')),
}));

import { pirAdd } from '../../../../src/modules/pir/pir-domain';
import type { AuthContext, AuthUser } from '../../../../src/types/user';
import type { PirAddInput } from '../../../../src/generated/graphql';

/** Creates a PIR of a type, with nothing else filled. */
const addPir = (pirType: string) => pirAdd({} as AuthContext, {} as AuthUser, { pir_type: pirType } as PirAddInput);

describe('PIR creation: CUSTOM_PIR feature flag', () => {
  beforeEach(() => {
    enabledFeatures.flags = [];
  });

  it('should refuse a custom PIR without the feature flag', async () => {
    await expect(addPir('THREAT_CUSTOM')).rejects.toThrow('Feature is disabled');
  });

  it('should accept a custom PIR with the feature flag', async () => {
    enabledFeatures.flags = ['CUSTOM_PIR'];

    await expect(addPir('THREAT_CUSTOM')).rejects.toThrow('criteria validation reached');
  });

  it('should not need the feature flag for a threat landscape PIR', async () => {
    await expect(addPir('THREAT_LANDSCAPE')).rejects.toThrow('criteria validation reached');
  });
});
