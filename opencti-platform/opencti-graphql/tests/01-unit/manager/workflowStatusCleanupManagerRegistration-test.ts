import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ManagerDefinition } from '../../../src/manager/managerModule';

const ENABLED_KEY = 'workflow_status_cleanup_manager:enabled';

// The cleanup managers the workflow module lists, from a fresh load of the configuration
const listedCleanupManagers = async (enabled?: boolean) => {
  vi.resetModules();
  const { default: conf, ENABLED_FEATURE_FLAGS } = await import('../../../src/config/conf');
  // The manager must be listed without any feature flag turned on.
  ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
  if (enabled !== undefined) {
    conf.set(ENABLED_KEY, enabled);
  }
  const { default: workflowModule } = await import('../../../src/modules/workflow/workflow-module');
  return (workflowModule.managers ?? []).filter((definition: ManagerDefinition) => definition.id === 'WORKFLOW_STATUS_CLEANUP_MANAGER');
};

describe('Workflow status cleanup manager registration', () => {
  afterEach(async () => {
    const { default: conf } = await import('../../../src/config/conf');
    conf.clear(ENABLED_KEY);
  });

  it('registers the workflow status cleanup manager with the flag gone', async () => {
    const managers = await listedCleanupManagers();

    expect(managers).toHaveLength(1);
    const [definition] = managers;
    expect(definition.enabled()).toBe(true);
    expect(definition.enabledToStart()).toBe(true);
  });

  it('is switched off by the workflow_status_cleanup_manager:enabled setting', async () => {
    const managers = await listedCleanupManagers(false);

    expect(managers).toHaveLength(1);
    const [definition] = managers;
    expect(definition.enabled()).toBe(false);
    expect(definition.enabledToStart()).toBe(false);
  });
});
