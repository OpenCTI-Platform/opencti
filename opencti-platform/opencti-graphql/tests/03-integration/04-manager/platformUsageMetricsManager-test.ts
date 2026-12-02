import { describe, expect, it } from 'vitest';
import { computeUsageMetrics } from '../../../src/manager/platformUsageMetricsManager';
import { redisSetPlatformUsageMetrics } from '../../../src/database/redis';
import { ENGINE_STATUSES } from '../../../src/telemetry/platformHealthMetrics';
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
});
