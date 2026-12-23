import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ManagerDefinition } from '../../../src/manager/managerModule';

const { registerManager } = vi.hoisted(() => ({ registerManager: vi.fn() }));

vi.mock('../../../src/manager/managerModule', () => ({
  registerManager,
}));

const ENABLED_KEY = 'data_sanity_manager:enabled';

const importManager = async (enabled?: boolean) => {
  vi.resetModules();
  const { default: conf } = await import('../../../src/config/conf');
  if (enabled !== undefined) {
    conf.set(ENABLED_KEY, enabled);
  }
  await import('../../../src/manager/dataSanityManager');
  return registerManager.mock.calls
    .map(([definition]) => definition as ManagerDefinition)
    .filter((definition) => definition.id === 'DATA_SANITY_MANAGER');
};

// RFC-OCTI-0025/TST-064: the setting of the manager is the switch of its periodic operations
describe('Data sanity manager registration', () => {
  beforeEach(() => {
    registerManager.mockClear();
  });

  afterEach(async () => {
    const { default: conf } = await import('../../../src/config/conf');
    conf.clear(ENABLED_KEY);
  });

  it('should give its lock to the handler', async () => {
    const definitions = await importManager();
    expect(definitions).toHaveLength(1);
    expect(definitions[0].enabledToStart()).toBe(true);
    expect(definitions[0].cronSchedulerHandler?.lockInHandlerParams).toBe(true);
  });

  it('should not start when it is disabled by configuration', async () => {
    const definitions = await importManager(false);
    expect(definitions).toHaveLength(1);
    expect(definitions[0].enabledToStart()).toBe(false);
  });
});
