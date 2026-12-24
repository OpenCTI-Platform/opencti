import { type ManagerDefinition, registerManager } from './managerModule';
import conf, { booleanConf, logApp } from '../config/conf';
import { getEngineClusterStatus, getEngineDiskAllocation, getEngineUsedSize } from '../database/engine';
import { getQueueConsumersByType } from '../database/rabbitmq';
import { getIndexedFilesUsedSize } from '../modules/internal/document/document-domain';
import { redisGetPlatformUsageMetrics, redisSetPlatformUsageMetrics } from '../database/redis';
import { executionContext, SYSTEM_USER } from '../utils/access';
import {
  DEFAULT_USAGE_METRICS_INTERVAL_MS,
  ENGINE_STATUSES,
  type EngineStatus,
  parseCachedUsageMetrics,
  type PlatformUsageMetrics,
  withTimeout,
} from '../telemetry/platformHealthMetrics';

const PLATFORM_USAGE_METRICS_MANAGER_ENABLED = booleanConf('platform_usage_metrics_manager:enabled', true);
const PLATFORM_USAGE_METRICS_MANAGER_KEY = conf.get('platform_usage_metrics_manager:lock_key') || 'platform_usage_metrics_manager_lock';
// Shares the same config key as the reading side (platformHealthMetrics' adoptSharedUsageMetrics),
// "usage_metrics_interval" is the one interval that drives both how often this manager
// recomputes and how often every node polls the resulting shared value.
const SCHEDULE_TIME = conf.get('app:health_monitoring:usage_metrics_interval') ?? DEFAULT_USAGE_METRICS_INTERVAL_MS;
// The shared value outlives one interval so it never expires between two ticks, whatever the collection duration:
// the cross-node deduplication relies on its collection date instead (see platformUsageMetricsHandler).
const USAGE_METRICS_TTL_SECONDS = Math.max(2, Math.round((2 * SCHEDULE_TIME) / 1000));

// A failed collection resets the metric to null so neither Prometheus nor the
// health endpoint reports a stale value as if it were freshly measured.
const collectUsageMetric = async <K extends keyof PlatformUsageMetrics>(
  metrics: PlatformUsageMetrics,
  name: K,
  collect: () => Promise<PlatformUsageMetrics[K]>,
): Promise<void> => {
  try {
    metrics[name] = await withTimeout(collect(), `Timeout collecting ${name}`);
  } catch (error) {
    metrics[name] = null;
    logApp.warn('[HEALTH] Unable to collect platform usage metric', { metric: name, cause: error });
  }
};

export const toEngineStatus = (status: string | undefined): EngineStatus | null => {
  return ENGINE_STATUSES.find((known) => known === status) ?? null;
};

export const toDiskUsedPercent = (allocation: Array<Record<string, unknown>>): number | null => {
  const percents = allocation
    .map((node) => Number(node['disk.percent']))
    .filter((percent) => Number.isFinite(percent));
  return percents.length > 0 ? Math.min(100, Math.max(...percents)) : null;
};

export const computeUsageMetrics = async (): Promise<PlatformUsageMetrics> => {
  const context = executionContext('platform_usage_metrics_manager');
  const metrics: PlatformUsageMetrics = { es_used_size: null, es_status: null, es_disk_used_percent: null, s3_used_size: null, queue_consumers: null };
  await Promise.all([
    collectUsageMetric(metrics, 'es_used_size', () => getEngineUsedSize()),
    collectUsageMetric(metrics, 'es_status', async () => toEngineStatus(await getEngineClusterStatus())),
    collectUsageMetric(metrics, 'es_disk_used_percent', async () => toDiskUsedPercent(await getEngineDiskAllocation())),
    // Kept under its historical name: the sum of the indexed file sizes, not a bucket listing.
    collectUsageMetric(metrics, 's3_used_size', () => getIndexedFilesUsedSize(context)),
    collectUsageMetric(metrics, 'queue_consumers', () => getQueueConsumersByType(context, SYSTEM_USER)),
  ]);
  return metrics;
};

const isFreshlyPublished = (cached: object | null): boolean => {
  const collectedAt = (cached as { collected_at?: unknown } | null)?.collected_at;
  return typeof collectedAt === 'number' && Date.now() - collectedAt < SCHEDULE_TIME / 2;
};

// The cron manager already guarantees at most one node runs this per tick, but nothing
// synchronizes node timers with each other: skip when another node just published, so a node
// that ticks moments after another doesn't recompute for nothing.
export const platformUsageMetricsHandler = async (): Promise<void> => {
  const cached = await redisGetPlatformUsageMetrics();
  if (parseCachedUsageMetrics(cached) !== null && isFreshlyPublished(cached)) {
    return;
  }
  const metrics = await computeUsageMetrics();
  await redisSetPlatformUsageMetrics({ ...metrics, collected_at: Date.now() }, USAGE_METRICS_TTL_SECONDS);
};

const PLATFORM_USAGE_METRICS_MANAGER_DEFINITION: ManagerDefinition = {
  id: 'PLATFORM_USAGE_METRICS_MANAGER',
  label: 'Platform usage metrics manager',
  executionContext: 'platform_usage_metrics_manager',
  cronSchedulerHandler: {
    handler: platformUsageMetricsHandler,
    interval: SCHEDULE_TIME,
    // Collected at start: otherwise /health and the first XTM One registrations wait a whole interval for it
    runOnStart: true,
    lockKey: PLATFORM_USAGE_METRICS_MANAGER_KEY,
  },
  enabledByConfig: PLATFORM_USAGE_METRICS_MANAGER_ENABLED && SCHEDULE_TIME > 0,
  enabledToStart(): boolean {
    return this.enabledByConfig;
  },
  enabled(): boolean {
    return this.enabledByConfig;
  },
};

registerManager(PLATFORM_USAGE_METRICS_MANAGER_DEFINITION);
