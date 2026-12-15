import { ValueType } from '@opentelemetry/api';
import conf, { logApp } from '../config/conf';
import { meterManager } from '../config/tracing';
import { isEngineAlive } from '../database/engine';
import { isStorageAlive } from '../database/raw-file-storage';
import { rabbitMQIsAlive } from '../database/rabbitmq';
import { redisGetPlatformUsageMetrics, redisIsAlive } from '../database/redis';

export const HEALTH_DEPENDENCIES = ['elasticsearch', 'storage', 'rabbitmq', 'redis'] as const;
export type HealthDependency = typeof HEALTH_DEPENDENCIES[number];

export interface DependencyStatus {
  isAlive: boolean;
  error: string | null;
  checkedAt: number | null;
}

export const ENGINE_STATUSES = ['green', 'yellow', 'red'] as const;
export type EngineStatus = typeof ENGINE_STATUSES[number];

export interface PlatformUsageMetrics {
  es_used_size: number | null;
  es_status: EngineStatus | null;
  // The fullest data node: the engine stops writing on a node past its flood stage watermark
  es_disk_used_percent: number | null;
  s3_used_size: number | null;
  queue_consumers: Record<string, number> | null;
}

export interface PlatformHealthStatus {
  initialized: boolean;
  isHealthy: boolean;
  failures: string[];
  dependencies: Record<HealthDependency, boolean>;
}

const CHECK_TIMEOUT_MS = 15_000;
const DEFAULT_DEPENDENCY_CHECK_INTERVAL_MS = 30_000;
// While a dependency stays unreachable, how often a warning reminds that the outage is still going on.
const OUTAGE_REMINDER_INTERVAL_MS = 300_000;
// Also the cadence at which `platformUsageMetricsManager` recomputes and republishes the shared value.
export const DEFAULT_USAGE_METRICS_INTERVAL_MS = 300_000;

const buildInitialStatuses = (): Record<HealthDependency, DependencyStatus> => {
  return HEALTH_DEPENDENCIES.reduce((statuses, dependency) => {
    statuses[dependency] = { isAlive: false, error: null, checkedAt: null };
    return statuses;
  }, {} as Record<HealthDependency, DependencyStatus>);
};

const buildInitialUsageMetrics = (): PlatformUsageMetrics => ({
  es_used_size: null,
  es_status: null,
  es_disk_used_percent: null,
  s3_used_size: null,
  queue_consumers: null,
});

let dependencyStatuses = buildInitialStatuses();
let usageMetrics: PlatformUsageMetrics = buildInitialUsageMetrics();
let dependencyCheckInterval: NodeJS.Timeout | null = null;
let usageMetricsInterval: NodeJS.Timeout | null = null;
let gaugesRegistered = false;

// Unreachable dependencies. An outage is logged as one event: an error when it starts,
// an info when it ends, and in between a periodic warning, the other failed checks at debug.
interface DependencyOutage {
  startedAt: number;
  remindedAt: number;
  failedChecks: number;
}
let dependencyOutages: Partial<Record<HealthDependency, DependencyOutage>> = {};

const dependencyProbes: Record<HealthDependency, () => Promise<unknown>> = {
  elasticsearch: isEngineAlive,
  storage: isStorageAlive,
  rabbitmq: rabbitMQIsAlive,
  redis: redisIsAlive,
};

// Bound a probe so one unresponsive dependency cannot stall the whole refresh cycle.
// Exported so `platformUsageMetricsManager` bounds its own collection the same way.
export const withTimeout = async <T>(promise: Promise<T>, message: string): Promise<T> => {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(Error(message)), CHECK_TIMEOUT_MS);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
};

// Only dependencies that have actually been probed can be declared failing:
// a not-yet-checked dependency is reported through the initialized flag instead.
export const buildHealthFailures = (statuses: Record<HealthDependency, DependencyStatus>): string[] => {
  return HEALTH_DEPENDENCIES
    .filter((dependency) => statuses[dependency].checkedAt !== null && !statuses[dependency].isAlive)
    .map((dependency) => `${dependency}: ${statuses[dependency].error ?? 'unavailable'}`);
};

const logDependencyFailure = (dependency: HealthDependency, error: unknown, now: number) => {
  const outage = dependencyOutages[dependency];
  // Up to now alive, or first check at startup
  if (!outage) {
    dependencyOutages[dependency] = { startedAt: now, remindedAt: now, failedChecks: 1 };
    logApp.error('[HEALTH] Dependency check failed', { dependency, cause: error });
    return;
  }
  outage.failedChecks += 1;
  const meta = { dependency, cause: error, outageDurationMs: now - outage.startedAt, failedChecks: outage.failedChecks };
  if (now - outage.remindedAt >= OUTAGE_REMINDER_INTERVAL_MS) {
    outage.remindedAt = now;
    logApp.warn('[HEALTH] Dependency still unreachable', meta);
  } else {
    logApp.debug('[HEALTH] Dependency check failed', meta);
  }
};

const logDependencySuccess = (dependency: HealthDependency, now: number) => {
  const outage = dependencyOutages[dependency];
  if (outage) {
    delete dependencyOutages[dependency];
    logApp.info('[HEALTH] Dependency reachable again', { dependency, outageDurationMs: now - outage.startedAt, failedChecks: outage.failedChecks });
  }
};

const probeDependencies = async (): Promise<void> => {
  await Promise.all(HEALTH_DEPENDENCIES.map(async (dependency) => {
    try {
      await withTimeout(dependencyProbes[dependency](), `Timeout checking ${dependency} health`);
      const now = Date.now();
      dependencyStatuses[dependency] = { isAlive: true, error: null, checkedAt: now };
      logDependencySuccess(dependency, now);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const now = Date.now();
      dependencyStatuses[dependency] = { isAlive: false, error: message, checkedAt: now };
      logDependencyFailure(dependency, error, now);
    }
  }));
};

// A refresh can last up to the probe timeout, longer than a short configured check interval.
// A refresh asked for while one is running joins it rather than starting another, so the results
// of two refreshes never land out of order (a stale failure after a newer success would open an outage).
let runningRefresh: Promise<void> | null = null;

export const refreshDependencyStatus = (): Promise<void> => {
  if (!runningRefresh) {
    runningRefresh = probeDependencies().finally(() => {
      runningRefresh = null;
    });
  }
  return runningRefresh;
};

const isNullableNumber = (value: unknown): value is number | null => value === null || typeof value === 'number';
const isNullableEngineStatus = (value: unknown): value is EngineStatus | null => value === null || ENGINE_STATUSES.includes(value as EngineStatus);

// Redis holds whatever the node that won the last collection wrote, so the payload is
// validated before being adopted rather than trusted to still match the current shape.
export const parseCachedUsageMetrics = (cached: unknown): PlatformUsageMetrics | null => {
  if (cached === null || typeof cached !== 'object') {
    return null;
  }
  // A value published by a node of a previous version has no search engine health: read as not collected
  const { es_used_size, es_status = null, es_disk_used_percent = null, s3_used_size, queue_consumers } = cached as Record<keyof PlatformUsageMetrics, unknown>;
  if (!isNullableNumber(es_used_size) || !isNullableNumber(es_disk_used_percent) || !isNullableNumber(s3_used_size) || !isNullableEngineStatus(es_status)) {
    return null;
  }
  if (queue_consumers !== null && (typeof queue_consumers !== 'object' || !Object.values(queue_consumers as object).every((count) => typeof count === 'number'))) {
    return null;
  }
  return { es_used_size, es_status, es_disk_used_percent, s3_used_size, queue_consumers: queue_consumers as Record<string, number> | null };
};

// Collection (engine stats, indexed files size, broker queues) is cluster wide, so it's owned by
// `platformUsageMetricsManager` (one node computes and publishes it per interval through Redis).
// This node only adopts whatever is currently published; if nothing has been published yet
// (cold start, or between the TTL expiring and the manager's next tick), metrics stay empty rather
// than serving a stale in-memory value as if it were still current.
export const adoptSharedUsageMetrics = async (): Promise<void> => {
  const cached = parseCachedUsageMetrics(await redisGetPlatformUsageMetrics());
  usageMetrics = cached ?? buildInitialUsageMetrics();
};

const registerHealthGauges = () => {
  if (gaugesRegistered) {
    return;
  }
  const meter = meterManager.meterProvider.getMeter('opencti-platform-health');
  const dependencyUpGauge = meter.createObservableGauge('opencti_dependency_up', {
    valueType: ValueType.INT,
    description: 'Connectivity state of a platform dependency (1 up, 0 down)',
  });
  dependencyUpGauge.addCallback((result) => {
    HEALTH_DEPENDENCIES.forEach((dependency) => {
      if (dependencyStatuses[dependency].checkedAt !== null) {
        result.observe(dependencyStatuses[dependency].isAlive ? 1 : 0, { dependency });
      }
    });
  });
  const esUsedSizeGauge = meter.createObservableGauge('opencti_elasticsearch_used_size_bytes', {
    valueType: ValueType.INT,
    description: 'Total Elasticsearch/OpenSearch primary store size, replicas excluded',
  });
  esUsedSizeGauge.addCallback((result) => {
    if (usageMetrics.es_used_size !== null) {
      result.observe(usageMetrics.es_used_size);
    }
  });
  const storageUsedSizeGauge = meter.createObservableGauge('opencti_storage_used_size_bytes', {
    valueType: ValueType.INT,
    description: 'Total size of the files stored by the platform, summed from their indexed size',
  });
  storageUsedSizeGauge.addCallback((result) => {
    if (usageMetrics.s3_used_size !== null) {
      result.observe(usageMetrics.s3_used_size);
    }
  });
  const queueConsumersGauge = meter.createObservableGauge('opencti_queue_consumers', {
    valueType: ValueType.INT,
    description: 'Number of active consumers on the push queues, per connector type',
  });
  queueConsumersGauge.addCallback((result) => {
    Object.entries(usageMetrics.queue_consumers ?? {}).forEach(([connectorType, consumers]) => {
      result.observe(consumers, { connector_type: connectorType });
    });
  });
  gaugesRegistered = true;
};

export const getPlatformHealthStatus = (): PlatformHealthStatus => {
  const initialized = HEALTH_DEPENDENCIES.every((dependency) => dependencyStatuses[dependency].checkedAt !== null);
  const failures = buildHealthFailures(dependencyStatuses);
  const dependencies = HEALTH_DEPENDENCIES.reduce((states, dependency) => {
    states[dependency] = dependencyStatuses[dependency].isAlive;
    return states;
  }, {} as Record<HealthDependency, boolean>);
  return { initialized, isHealthy: initialized && failures.length === 0, failures, dependencies };
};

export const getPlatformUsageMetrics = (): PlatformUsageMetrics => {
  const { es_used_size, es_status, es_disk_used_percent, s3_used_size, queue_consumers } = usageMetrics;
  return {
    es_used_size,
    es_status,
    es_disk_used_percent,
    s3_used_size,
    queue_consumers: queue_consumers === null ? null : { ...queue_consumers },
  };
};

export const startPlatformHealthMonitor = async (): Promise<void> => {
  if (dependencyCheckInterval) {
    return; // Already running
  }
  registerHealthGauges();
  const dependencyCheckIntervalMs = conf.get('app:health_monitoring:dependency_check_interval') ?? DEFAULT_DEPENDENCY_CHECK_INTERVAL_MS;
  const usageMetricsIntervalMs = conf.get('app:health_monitoring:usage_metrics_interval') ?? DEFAULT_USAGE_METRICS_INTERVAL_MS;
  // Awaited when it works so the health endpoint exposes a meaningful state as soon as the API accepts traffic,
  // but startup keeps going if this first refresh fails unexpectedly.
  try {
    await refreshDependencyStatus();
  } catch (error) {
    logApp.error('[HEALTH] Initial dependency status refresh failed', { cause: error });
  }
  dependencyCheckInterval = setInterval(() => {
    refreshDependencyStatus().catch((error) => {
      logApp.error('[HEALTH] Dependency status refresh failed', { cause: error });
    });
  }, dependencyCheckIntervalMs);
  if (usageMetricsIntervalMs > 0) {
    // Collection itself (compute + publish) is owned by `platformUsageMetricsManager`;
    // this node only polls the shared value, so it's cheap enough to await on the startup path.
    usageMetricsInterval = setInterval(() => {
      adoptSharedUsageMetrics().catch((error) => {
        logApp.error('[HEALTH] Usage metrics refresh failed', { cause: error });
      });
    }, usageMetricsIntervalMs);
    try {
      await adoptSharedUsageMetrics();
    } catch (error) {
      logApp.error('[HEALTH] Initial usage metrics adoption failed', { cause: error });
    }
  }
  logApp.info('[HEALTH] Platform health monitoring started', { dependencyCheckIntervalMs, usageMetricsIntervalMs });
};

export const stopPlatformHealthMonitor = (): void => {
  if (dependencyCheckInterval) {
    clearInterval(dependencyCheckInterval);
    dependencyCheckInterval = null;
  }
  if (usageMetricsInterval) {
    clearInterval(usageMetricsInterval);
    usageMetricsInterval = null;
  }
  dependencyStatuses = buildInitialStatuses();
  dependencyOutages = {};
  usageMetrics = buildInitialUsageMetrics();
  logApp.info('[HEALTH] Platform health monitoring stopped');
};
