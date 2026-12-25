import conf, { booleanConf, isFeatureEnabled, logApp, THREAT_HUNTING_FEATURE_FLAG } from '../config/conf';
import { closeOverdueHuntRuns, deleteOldHuntRunDetails, deleteOrphanHuntRuns } from '../modules/hunt/huntRun/huntRun-domain';
import { executionContext } from '../utils/access';
import { type ManagerDefinition, registerManager } from './managerModule';

const HUNT_MANAGER_ENABLED = booleanConf('hunt_manager:enabled', true);
const HUNT_MANAGER_KEY = conf.get('hunt_manager:lock_key') || 'hunt_manager_lock';
const SCHEDULE_TIME = conf.get('hunt_manager:interval') || 600000; // 10 minutes

// Gives up on the platforms that do not answer, and deletes what must not be kept.
export const huntManagerHandler = async () => {
  const context = executionContext('hunt_manager');
  for (const task of [closeOverdueHuntRuns, deleteOldHuntRunDetails, deleteOrphanHuntRuns]) {
    try {
      await task(context);
    } catch (err) {
      logApp.error('[OPENCTI-MODULE] Hunt manager task error', { cause: err, manager: 'HUNT_MANAGER', task: task.name });
    }
  }
};

const HUNT_MANAGER_DEFINITION: ManagerDefinition = {
  id: 'HUNT_MANAGER',
  label: 'Hunt manager',
  executionContext: 'hunt_manager',
  cronSchedulerHandler: {
    handler: huntManagerHandler,
    interval: SCHEDULE_TIME,
    lockKey: HUNT_MANAGER_KEY,
  },
  enabledByConfig: HUNT_MANAGER_ENABLED,
  enabledToStart(): boolean {
    return this.enabledByConfig && isFeatureEnabled(THREAT_HUNTING_FEATURE_FLAG);
  },
  enabled(): boolean {
    return this.enabledToStart();
  },
};

registerManager(HUNT_MANAGER_DEFINITION);
