import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

// A fake redis client: the hashes of the platforms' loads in memory, nothing is connected.
const { hashes, expiries, cluster, mockClient } = vi.hoisted(() => {
  const store = new Map<string, Map<string, string>>();
  const hash = (key: string) => {
    if (!store.has(key)) store.set(key, new Map());
    return store.get(key) as Map<string, string>;
  };
  // field and value, or an object of them (HSET key field value [field value ...])
  const hset = (key: string, field: string | Record<string, string>, value?: string) => {
    Object.entries(typeof field === 'string' ? { [field]: value as string } : field).forEach(([name, text]) => hash(key).set(name, text));
    return 1;
  };
  const expiries = new Map<string, number>();
  // the sorted set of the cluster instances (registerClusterInstance): member -> score (registration time)
  const cluster = new Map<string, number>();
  const hdel = (key: string, ...fields: string[]) => fields.filter((field) => hash(key).delete(field)).length;
  // A transaction: its commands queued, applied together on exec
  const multi = () => {
    const queued: (() => number)[] = [];
    const tx = {
      hset: (key: string, field: string | Record<string, string>, value?: string) => {
        queued.push(() => hset(key, field, value));
        return tx;
      },
      expire: (key: string, seconds: number) => {
        queued.push(() => {
          expiries.set(key, seconds);
          return 1;
        });
        return tx;
      },
      hdel: (key: string, ...fields: string[]) => {
        queued.push(() => hdel(key, ...fields));
        return tx;
      },
      exec: async () => queued.map((command): [null, number] => [null, command()]),
    };
    return tx;
  };
  const client = {
    on: vi.fn(),
    disconnect: vi.fn(),
    multi: vi.fn(multi),
    hset: vi.fn(async (key: string, field: string, value: string) => hset(key, field, value)),
    hgetall: vi.fn(async (key: string) => Object.fromEntries(hash(key))),
    hmget: vi.fn(async (key: string, ...fields: string[]) => fields.map((field) => hash(key).get(field) ?? null)),
    zcount: vi.fn(async (_key: string, min: number) => [...cluster.values()].filter((score) => score >= min).length),
    hdel: vi.fn(async (key: string, ...fields: string[]) => hdel(key, ...fields)),
  };
  return { hashes: store, expiries, cluster, mockClient: client };
});

vi.mock('ioredis', () => ({
  Redis: vi.fn(function RedisMock() {
    return mockClient;
  }),
  Cluster: vi.fn(function ClusterMock() {
    return mockClient;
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

import { initializeRedisClients, redisQueueLeaseStore } from '../../../src/database/redis';

const WORK = '{intake}:nodes:work';
// read by the platforms of the previous versions (bytes, task 0040 L3; message counts before)
const BYTES = '{intake}:nodes:bytes';
const LEGACY = '{intake}:nodes';
const RATIOS = '{intake}:work_ratio';
const TTL = 30000;

describe('redis queue lease store: the loads of the platforms', () => {
  beforeAll(async () => {
    await initializeRedisClients();
  });

  beforeEach(() => {
    hashes.clear();
    expiries.clear();
    cluster.clear();
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(1_000_000);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should publish its load in work, and its bytes and message count for the previous versions, in one transaction', async () => {
    await redisQueueLeaseStore.publishBacklog('a:1', 120, 8400, 18);
    expect(hashes.get(WORK)?.get('a:1')).toBe('120:1000000');
    expect(hashes.get(BYTES)?.get('a:1')).toBe('8400:1000000');
    expect(hashes.get(LEGACY)?.get('a:1')).toBe('18:1000000');
    expect(mockClient.multi).toHaveBeenCalledTimes(1);
    expect(mockClient.hset).not.toHaveBeenCalled();
  });

  it('should read the live platforms, those of the previous versions with a load unknown', async () => {
    await redisQueueLeaseStore.publishBacklog('a:1', 120, 8400, 18);
    hashes.get(LEGACY)?.set('old:1', '40:1000000'); // first version: message counts only
    hashes.get(LEGACY)?.set('bytes:1', '30:1000000'); // task 0040 version: bytes and message counts
    hashes.get(BYTES)?.set('bytes:1', '5000:1000000');
    expect(await redisQueueLeaseStore.liveBacklogs(TTL)).toEqual(new Map([['a:1', 120], ['old:1', null], ['bytes:1', null]]));
  });

  it('should read the live platforms in bytes for a platform waiting for a ratio, the task 0040 version comparable too', async () => {
    await redisQueueLeaseStore.publishBacklog('a:1', 120, 8400, 18);
    hashes.get(LEGACY)?.set('old:1', '40:1000000');
    hashes.get(LEGACY)?.set('bytes:1', '30:1000000');
    hashes.get(BYTES)?.set('bytes:1', '5000:1000000');
    expect(await redisQueueLeaseStore.liveBacklogs(TTL, 'bytes')).toEqual(new Map([['a:1', 8400], ['old:1', null], ['bytes:1', 5000]]));
  });

  it('should count out a platform silent for a TTL, and remove the ones silent for ten', async () => {
    await redisQueueLeaseStore.publishBacklog('dead:1', 10, 100, 1);
    vi.setSystemTime(1_000_000 + 8 * TTL);
    await redisQueueLeaseStore.publishBacklog('silent:1', 20, 200, 2);
    vi.setSystemTime(1_000_000 + 10 * TTL + 1);
    await redisQueueLeaseStore.publishBacklog('a:1', 30, 300, 3);
    expect(await redisQueueLeaseStore.liveBacklogs(TTL)).toEqual(new Map([['a:1', 30]]));
    // dead for ten TTLs: removed from the hashes; silent for one: kept
    expect(hashes.get(WORK)?.has('dead:1')).toBe(false);
    expect(hashes.get(WORK)?.has('silent:1')).toBe(true);
    expect(hashes.get(BYTES)?.has('dead:1')).toBe(false);
    expect(hashes.get(LEGACY)?.has('dead:1')).toBe(false);
    expect(hashes.get(BYTES)?.has('silent:1')).toBe(true);
    expect(hashes.get(LEGACY)?.has('silent:1')).toBe(true);
  });

  it('should unpublish from the three hashes, in one transaction', async () => {
    await redisQueueLeaseStore.publishBacklog('a:1', 120, 8400, 18);
    await redisQueueLeaseStore.unpublish('a:1');
    expect(mockClient.multi).toHaveBeenCalledTimes(2);
    expect(mockClient.hdel).not.toHaveBeenCalled();
    expect(hashes.get(WORK)?.has('a:1')).toBe(false);
    expect(hashes.get(BYTES)?.has('a:1')).toBe(false);
    expect(hashes.get(LEGACY)?.has('a:1')).toBe(false);
    expect(await redisQueueLeaseStore.liveBacklogs(TTL)).toEqual(new Map());
  });

  it('should share the objects per byte of the queues, kept a week after the last write, unreadable ones absent', async () => {
    await redisQueueLeaseStore.publishWorkRatios(new Map([['q1', 0.002], ['q2', 0.00005]]));
    expect(hashes.get(RATIOS)?.get('q1')).toBe('0.002:1000000');
    expect(expiries.get(RATIOS)).toBe(7 * 86400);
    hashes.get(RATIOS)?.set('q3', 'garbage');
    expect(await redisQueueLeaseStore.workRatios(['q1', 'q2', 'q3', 'q4'])).toEqual(new Map([['q1', 0.002], ['q2', 0.00005]]));
    expect(await redisQueueLeaseStore.workRatios([])).toEqual(new Map());
  });

  it('should drop at its read the ratio of a queue not written for a week', async () => {
    hashes.set(RATIOS, new Map([['old', `0.5:${1_000_000 - 7 * 86400 * 1000 - 1}`], ['recent', `0.25:${1_000_000 - 1000}`]]));
    expect(await redisQueueLeaseStore.workRatios(['old', 'recent'])).toEqual(new Map([['recent', 0.25]]));
    expect(hashes.get(RATIOS)?.has('old')).toBe(false);
  });

  it('should count the platforms registered in the cluster within its expiry (2 min)', async () => {
    cluster.set('a', 1_000_000 - 30_000);
    cluster.set('b', 1_000_000 - 119_000);
    cluster.set('gone', 1_000_000 - 121_000);
    expect(await redisQueueLeaseStore.clusterSize()).toBe(2);
  });
});
