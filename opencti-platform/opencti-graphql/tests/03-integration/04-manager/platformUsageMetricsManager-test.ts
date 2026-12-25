import { afterEach, describe, expect, it, vi } from 'vitest';
import { computeUsageMetrics, platformUsageMetricsHandler } from '../../../src/manager/platformUsageMetricsManager';
import { redisGetPlatformUsageMetrics, redisSetPlatformUsageMetrics } from '../../../src/database/redis';
import { DEFAULT_USAGE_METRICS_INTERVAL_MS, ENGINE_STATUSES } from '../../../src/telemetry/platformHealthMetrics';
import { buildXtmOneHealthSnapshot } from '../../../src/modules/xtm/one/xtm-one-health';
import { ADMIN_USER, testContext } from '../../utils/testQuery';

// The values depend on the test platform: only that every metric is read from the real dependencies is checked.
describe('Platform usage metrics manager', () => {
  it('should collect every usage metric from the platform dependencies', async () => {
    const metrics = await computeUsageMetrics();

    expect(metrics.es_used_size).toEqual(expect.any(Number));
    expect(ENGINE_STATUSES).toContain(metrics.es_status);
    expect(metrics.es_disk_used_percent).toEqual(expect.any(Number));
    expect(metrics.s3_used_size).toEqual(expect.any(Number));
    expect(metrics.queue_consumers).toEqual(expect.any(Object));
  });

  it('should send the published search engine health in the XTM One snapshot', async () => {
    // The manager started by the test platform does not collect again while this value is published
    const metrics = await computeUsageMetrics();
    await redisSetPlatformUsageMetrics(metrics, 60);

    const snapshot = await buildXtmOneHealthSnapshot(testContext, ADMIN_USER);

    expect(snapshot.search_engine).toEqual({ status: metrics.es_status, disk_used_percent: metrics.es_disk_used_percent });
    expect(ENGINE_STATUSES).toContain(snapshot.search_engine?.status);
    expect(snapshot.connectors).toEqual(expect.any(Array));
    expect(snapshot.rabbitmq).toEqual({ queue_messages: expect.any(Number), consumers: expect.any(Number) });
  });

  describe('refresh of the published metrics', () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    it('should refresh at the first scheduled tick the value collected at start, without leaving a gap', async () => {
      const metrics = await computeUsageMetrics();
      const collectedAtStart = Date.now();
      await redisSetPlatformUsageMetrics({ ...metrics, collected_at: collectedAtStart }, 600);

      vi.useFakeTimers({ toFake: ['Date'] });
      vi.setSystemTime(collectedAtStart + DEFAULT_USAGE_METRICS_INTERVAL_MS - 1000);
      await platformUsageMetricsHandler();

      const refreshed = await redisGetPlatformUsageMetrics() as { collected_at: number };
      expect(refreshed.collected_at).toBeGreaterThan(collectedAtStart);
    });

    it('should not collect again a value another node just published', async () => {
      const metrics = await computeUsageMetrics();
      const collectedAt = Date.now();
      await redisSetPlatformUsageMetrics({ ...metrics, collected_at: collectedAt }, 600);

      await platformUsageMetricsHandler();

      expect(await redisGetPlatformUsageMetrics()).toMatchObject({ collected_at: collectedAt });
    });
  });
});
