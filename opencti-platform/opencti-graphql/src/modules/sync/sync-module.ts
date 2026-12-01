import type { ModuleDescriptor } from '../module-descriptor';
import { SYNC_INFLIGHT_CLEANUP_MANAGER_DEFINITION, SYNC_INFLIGHT_CLEANUP_MANAGER_ENABLED } from '../../manager/syncInflightCleanupManager';

const syncModule: ModuleDescriptor = {
  id: 'sync',
  // Registered only when enabled, as it was on import
  managers: SYNC_INFLIGHT_CLEANUP_MANAGER_ENABLED ? [SYNC_INFLIGHT_CLEANUP_MANAGER_DEFINITION] : [],
};

export default syncModule;
