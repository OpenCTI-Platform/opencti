import conf, { booleanConf, CASE_NUMBERING_FEATURE_FLAG, isFeatureEnabled } from '../config/conf';
import { backfillShortIds } from '../database/short-id-backfill';
import { executionContext, SYSTEM_USER } from '../utils/access';
import { type ManagerDefinition, registerManager } from './managerModule';

// Gives a short ID to the entities created before the feature, see short-id-backfill.ts.
// Only one node runs it (lock). Once the backfill is done, a run only counts the entities without short ID.
const SHORT_ID_BACKFILL_MANAGER_ENABLED = booleanConf('short_id_backfill_manager:enabled', true);
const SHORT_ID_BACKFILL_MANAGER_KEY = conf.get('short_id_backfill_manager:lock_key') || 'short_id_backfill_manager_lock';
const SCHEDULE_TIME = conf.get('short_id_backfill_manager:interval') || 60000;
const BATCH_SIZE = conf.get('short_id_backfill_manager:batch_size') || 1000;

const shortIdBackfillHandler = async (lock: { signal: AbortSignal }) => {
  const context = executionContext('short_id_backfill_manager', SYSTEM_USER);
  await backfillShortIds(context, { batchSize: BATCH_SIZE, signal: lock.signal });
};

const SHORT_ID_BACKFILL_MANAGER_DEFINITION: ManagerDefinition = {
  id: 'SHORT_ID_BACKFILL_MANAGER',
  label: 'Short ID backfill manager',
  executionContext: 'short_id_backfill_manager',
  cronSchedulerHandler: {
    handler: shortIdBackfillHandler,
    interval: SCHEDULE_TIME,
    lockKey: SHORT_ID_BACKFILL_MANAGER_KEY,
    lockInHandlerParams: true,
  },
  enabledByConfig: SHORT_ID_BACKFILL_MANAGER_ENABLED,
  enabledToStart(): boolean {
    return this.enabledByConfig;
  },
  enabled(): boolean {
    return this.enabledByConfig;
  },
};

if (isFeatureEnabled(CASE_NUMBERING_FEATURE_FLAG)) {
  registerManager(SHORT_ID_BACKFILL_MANAGER_DEFINITION);
}
