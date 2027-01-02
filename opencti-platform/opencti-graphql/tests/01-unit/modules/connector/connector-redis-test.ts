import { beforeEach, describe, expect, it, vi } from 'vitest';

const mockRedisGet = vi.fn();
const mockRedisSet = vi.fn();
const mockPipeline = { zcount: vi.fn(), zrange: vi.fn(), exec: vi.fn() };
const mockRedisPipeline = vi.fn(() => mockPipeline);
const mockRedisTx = vi.fn();

vi.mock('../../../../src/database/redis', () => ({
  getClientBase: () => ({
    get: mockRedisGet,
    set: mockRedisSet,
    pipeline: mockRedisPipeline,
  }),
  redisTx: (...args: unknown[]) => mockRedisTx(...args),
}));

import {
  redisAddConnectorStart,
  redisGetConnectorsStarts,
  redisGetManagedConnectorAutoUpgradeStatus,
  redisSetManagedConnectorAutoUpgradeStatus,
} from '../../../../src/modules/connector/connector-redis';

describe('connector Redis', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should store the catalog manager initialization status', async () => {
    const status = {
      status: 'ready' as const,
      platformVersion: '7.2.0-test',
      startedAt: 100,
      completedAt: 200,
    };

    await redisSetManagedConnectorAutoUpgradeStatus(status);

    expect(mockRedisSet).toHaveBeenCalledWith('managed_connector_auto_upgrade_status', JSON.stringify(status));
  });

  it('should read the catalog manager initialization status', async () => {
    const status = {
      status: 'running',
      platformVersion: '7.2.0-test',
      startedAt: 100,
    };
    mockRedisGet.mockResolvedValue(JSON.stringify(status));

    await expect(redisGetManagedConnectorAutoUpgradeStatus()).resolves.toEqual(status);
  });

  it('should ignore an invalid catalog manager initialization status', async () => {
    mockRedisGet.mockResolvedValue('{invalid');

    await expect(redisGetManagedConnectorAutoUpgradeStatus()).resolves.toBeNull();
  });

  // The sorted set semantics (window, trim, expiry) are covered on a real Redis by the integration tests
  describe('connectors starts', () => {
    it('should fail when a command of the recording transaction fails', async () => {
      const startedAt = '2026-12-25T09:55:00.000Z';
      mockRedisTx.mockResolvedValueOnce([[null, 1], [null, 0], [null, 0], [null, 1]]);
      await expect(redisAddConnectorStart('looping', startedAt)).resolves.toBeUndefined();

      mockRedisTx.mockResolvedValueOnce([[new Error('WRONGTYPE'), undefined], [null, 0], [null, 0], [null, 1]]);
      await expect(redisAddConnectorStart('looping', startedAt)).rejects.toThrow('WRONGTYPE');

      mockRedisTx.mockResolvedValueOnce(null);
      await expect(redisAddConnectorStart('looping', startedAt)).rejects.toThrow('No result');
    });

    it('should read the starts of all the connectors in one pipeline', async () => {
      mockPipeline.exec.mockResolvedValue([[null, 12], [null, ['member', '1766656500000']], [null, 0], [null, []]]);

      const starts = await redisGetConnectorsStarts(['looping', 'unknown']);

      expect(mockPipeline.exec).toHaveBeenCalledTimes(1);
      expect(starts.get('looping')).toEqual({ startsLastHour: 12, lastStartedAt: new Date(1766656500000).toISOString() });
      expect(starts.get('unknown')).toEqual({ startsLastHour: 0, lastStartedAt: null });
    });

    it('should fail rather than return a count that could not be read', async () => {
      mockPipeline.exec.mockResolvedValueOnce([[new Error('LOADING'), undefined], [null, []]]);
      await expect(redisGetConnectorsStarts(['looping'])).rejects.toThrow('LOADING');

      mockPipeline.exec.mockResolvedValueOnce(null);
      await expect(redisGetConnectorsStarts(['looping'])).rejects.toThrow('No result');
    });

    it('should not call Redis without connectors', async () => {
      expect(await redisGetConnectorsStarts([])).toEqual(new Map());
      expect(mockRedisPipeline).not.toHaveBeenCalled();
    });
  });
});
