import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { platformUsageMetricsHandler, toDiskUsedPercent, toEngineStatus } from '../../../src/manager/platformUsageMetricsManager';
import { redisGetPlatformUsageMetrics, redisSetPlatformUsageMetrics } from '../../../src/database/redis';
import { getEngineClusterStatus, getEngineDiskAllocation, getEngineUsedSize } from '../../../src/database/engine';
import { getQueueConsumersByType } from '../../../src/database/rabbitmq';
import { getIndexedFilesUsedSize } from '../../../src/modules/internal/document/document-domain';

vi.mock('../../../src/database/redis', () => ({
  redisGetPlatformUsageMetrics: vi.fn(),
  redisSetPlatformUsageMetrics: vi.fn(),
  redisIsAlive: vi.fn(),
}));
vi.mock('../../../src/database/engine', () => ({ getEngineUsedSize: vi.fn(), getEngineClusterStatus: vi.fn(), getEngineDiskAllocation: vi.fn(), isEngineAlive: vi.fn() }));
vi.mock('../../../src/database/raw-file-storage', () => ({ isStorageAlive: vi.fn() }));
vi.mock('../../../src/database/rabbitmq', () => ({ getQueueConsumersByType: vi.fn(), rabbitMQIsAlive: vi.fn() }));
vi.mock('../../../src/modules/internal/document/document-domain', () => ({ getIndexedFilesUsedSize: vi.fn() }));

describe('platformUsageMetricsManager: platformUsageMetricsHandler function', () => {
  const collected = { es_used_size: 10, es_status: 'green', es_disk_used_percent: 87, s3_used_size: 20, queue_consumers: { EXTERNAL_IMPORT: 3 } };

  const now = new Date('2026-01-01T00:00:00Z').getTime();

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(now);
    vi.mocked(getEngineUsedSize).mockResolvedValue(collected.es_used_size);
    vi.mocked(getEngineClusterStatus).mockResolvedValue('green');
    vi.mocked(getEngineDiskAllocation).mockResolvedValue([{ 'disk.percent': '40' }, { 'disk.percent': '87' }, { node: 'UNASSIGNED' }]);
    vi.mocked(getIndexedFilesUsedSize).mockResolvedValue(collected.s3_used_size);
    vi.mocked(getQueueConsumersByType).mockResolvedValue(collected.queue_consumers);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should not recompute when another node just published a value', async () => {
    vi.mocked(redisGetPlatformUsageMetrics).mockResolvedValue({ ...collected, collected_at: now - 1000 });

    await platformUsageMetricsHandler();

    expect(getEngineUsedSize).not.toHaveBeenCalled();
    expect(getIndexedFilesUsedSize).not.toHaveBeenCalled();
    expect(getQueueConsumersByType).not.toHaveBeenCalled();
    expect(redisSetPlatformUsageMetrics).not.toHaveBeenCalled();
  });

  it('should recompute a published value that is older than half the interval, before it expires', async () => {
    vi.mocked(redisGetPlatformUsageMetrics).mockResolvedValue({ ...collected, collected_at: now - 299_000 });

    await platformUsageMetricsHandler();

    expect(redisSetPlatformUsageMetrics).toHaveBeenCalledWith({ ...collected, collected_at: now }, 600);
  });

  it('should collect and publish the shared value when nothing was published yet', async () => {
    vi.mocked(redisGetPlatformUsageMetrics).mockResolvedValue(null);

    await platformUsageMetricsHandler();

    expect(redisSetPlatformUsageMetrics).toHaveBeenCalledWith({ ...collected, collected_at: now }, 600);
  });

  it('should publish null for a metric that failed to collect, instead of skipping it', async () => {
    vi.mocked(redisGetPlatformUsageMetrics).mockResolvedValue(null);
    vi.mocked(getEngineUsedSize).mockRejectedValue(new Error('ElasticSearch seems down'));

    await platformUsageMetricsHandler();

    expect(redisSetPlatformUsageMetrics).toHaveBeenCalledWith({ ...collected, es_used_size: null, collected_at: now }, 600);
  });

  it('should publish the search engine status and disk usage apart, each null when it cannot be read', async () => {
    vi.mocked(redisGetPlatformUsageMetrics).mockResolvedValue(null);
    vi.mocked(getEngineDiskAllocation).mockRejectedValue(new Error('ElasticSearch seems down'));

    await platformUsageMetricsHandler();

    expect(redisSetPlatformUsageMetrics).toHaveBeenCalledWith({ ...collected, es_disk_used_percent: null, collected_at: now }, 600);
  });

  it('should propagate the error and not publish when sharing the collected value fails', async () => {
    vi.mocked(redisGetPlatformUsageMetrics).mockResolvedValue(null);
    vi.mocked(redisSetPlatformUsageMetrics).mockRejectedValue(new Error('Redis seems down'));

    await expect(platformUsageMetricsHandler()).rejects.toThrow('Redis seems down');
  });
});

describe('platformUsageMetricsManager: search engine health', () => {
  it('should keep a known search engine status only', () => {
    expect(toEngineStatus('yellow')).toBe('yellow');
    expect(toEngineStatus('unknown')).toBeNull();
    expect(toEngineStatus(undefined)).toBeNull();
  });

  it('should report the disk usage of the fullest data node', () => {
    expect(toDiskUsedPercent([{ 'disk.percent': '40' }, { 'disk.percent': '87' }, { node: 'UNASSIGNED' }])).toBe(87);
    expect(toDiskUsedPercent([{ node: 'UNASSIGNED' }])).toBeNull();
  });
});
