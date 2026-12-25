import { v4 as uuidv4 } from 'uuid';
import conf from '../../config/conf';
import { FunctionalError } from '../../config/errors';
import { getClientBase } from '../../database/redis';
import { lockResources } from '../../lock/master-lock';

export const DAY_MS = 24 * 3600 * 1000;
const QUOTA_WINDOW_MS = DAY_MS;
const QUOTA_LOCK = 'hunt-launch-quota';

const limitOf = (key: string, defaultValue: number): number => {
  const value = Number(conf.get(`hunting:${key}`) ?? defaultValue);
  return Number.isFinite(value) && value > 0 ? value : defaultValue;
};

// Read at each use: an administrator changes them in the platform configuration.
export const huntLimits = () => ({
  maxValues: limitOf('max_values', 1000),
  maxRules: limitOf('max_rules', 20),
  maxRunsPerUser: limitOf('max_runs_per_user', 20),
  maxRunsPerPlatform: limitOf('max_runs_per_platform', 100),
  querySeconds: limitOf('query_seconds', 600),
  runSeconds: limitOf('run_seconds', 3600),
  eventsPerQuery: limitOf('events_per_query', 10000),
  examplesPerItem: limitOf('examples_per_item', 10),
  detailsRetentionDays: limitOf('details_retention_days', 90),
});

const userKey = (userId: string) => `hunt-launches:user:${userId}`;
const platformKey = (sourceId: string) => `hunt-launches:platform:${sourceId}`;

// Kept apart from the runs, so that deleting a run does not give its launch back.
const checkQuota = async (key: string, limit: number, message: string, data: Record<string, unknown>) => {
  const now = Date.now();
  await getClientBase().zremrangebyscore(key, 0, now - QUOTA_WINDOW_MS);
  const launches = await getClientBase().zcard(key);
  if (launches < limit) return;
  // One more launch is possible once enough of the oldest ones leave the window.
  const [, launchedAt] = await getClientBase().zrange(key, launches - limit, launches - limit, 'WITHSCORES');
  const retryAt = new Date(Number(launchedAt ?? now) + QUOTA_WINDOW_MS).toISOString();
  throw FunctionalError(message, { ...data, limit, retry_at: retryAt });
};

// Counts one launch for its user and each of its platforms, or refuses it. Returns how to give it back.
export const reserveHuntLaunch = async (userId: string, sourceIds: string[]) => {
  const { maxRunsPerUser, maxRunsPerPlatform } = huntLimits();
  const lock = await lockResources([QUOTA_LOCK]);
  try {
    await checkQuota(userKey(userId), maxRunsPerUser, 'You have reached the number of hunts allowed in 24 hours', { scope: 'user' });
    for (const sourceId of sourceIds) {
      await checkQuota(platformKey(sourceId), maxRunsPerPlatform, 'This platform has reached the number of hunts allowed in 24 hours', { scope: 'platform', source_id: sourceId });
    }
    const launch = uuidv4();
    const keys = [userKey(userId), ...sourceIds.map(platformKey)];
    for (const key of keys) {
      await getClientBase().zadd(key, Date.now(), launch);
      await getClientBase().pexpire(key, QUOTA_WINDOW_MS);
    }
    return async () => {
      for (const key of keys) await getClientBase().zrem(key, launch);
    };
  } finally {
    await lock.unlock();
  }
};
