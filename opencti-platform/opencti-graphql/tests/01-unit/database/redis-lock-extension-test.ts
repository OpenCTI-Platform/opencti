import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { TYPE_LOCK_ERROR } from '../../../src/config/errors';

// A fake redis client and a fake redlock whose extension always fails, nothing is connected.
const { mockClient, mockLock } = vi.hoisted(() => {
  const client = { on: vi.fn(), disconnect: vi.fn(), zremrangebyscore: vi.fn(async () => 0), zrange: vi.fn(async () => []) };
  const lock = {
    expiration: Date.now() + 60000,
    attempts: [],
    extend: vi.fn(async () => {
      throw new Error('Synthetic extension failure');
    }),
    release: vi.fn(async () => ({})),
  };
  return { mockClient: client, mockLock: lock };
});

vi.mock('ioredis', () => ({
  Redis: vi.fn(function RedisMock() {
    return mockClient;
  }),
  Cluster: vi.fn(function ClusterMock() {
    return mockClient;
  }),
}));
vi.mock('@sesamecare-oss/redlock', () => ({
  Redlock: vi.fn(function RedlockMock() {
    return { acquire: vi.fn(async () => mockLock) };
  }),
}));
vi.mock('graphql-redis-subscriptions', () => ({
  RedisPubSub: vi.fn(function RedisPubSubMock() {
    return {};
  }),
}));
vi.mock('../../../src/config/credentials', () => ({
  enrichWithRemoteCredentials: vi.fn(async (_service: string, auth: unknown) => auth),
}));
vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<any>();
  const overrides: Record<string, unknown> = { 'redis:mode': 'single', 'redis:ca': [], 'redis:hostname': 'redis.example.test', 'redis:port': 6379, 'redis:database': 0 };
  return {
    ...actual,
    default: { ...actual.default, get: (key: string) => (key in overrides ? overrides[key] : actual.default.get(key)) },
  };
});

import { initializeRedisClients, lockResource } from '../../../src/database/redis';

describe('lockResource extension failure', () => {
  const originalSend = process.send;

  beforeAll(async () => {
    await initializeRedisClients();
  });

  afterEach(() => {
    process.send = originalSend;
  });

  it('should abort the holder signal when the process has an unrelated IPC parent', async () => {
    // Started by a parent with an IPC channel (PM2, node --watch), without the child locking process
    const send = vi.fn();
    process.send = send;
    const lock = await lockResource(['synthetic-id'], { automaticExtension: false, retryCount: 0 });

    await lock.extend();

    expect(lock.signal.aborted).toBe(true);
    expect(lock.signal.reason).toEqual({ name: TYPE_LOCK_ERROR });
    expect(send).not.toHaveBeenCalled();
  });

  it('should report the abort over IPC when running in the child locking process', async () => {
    const send = vi.fn();
    process.send = send;
    const lock = await lockResource(['synthetic-id'], { automaticExtension: false, retryCount: 0, child_operation: 'synthetic-operation' });

    await lock.extend();

    expect(send).toHaveBeenCalledWith({ operation: 'synthetic-operation', type: 'abort', success: false });
  });
});
