import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Cluster, Redis } from 'ioredis';

const redisConfig = vi.hoisted(() => ({
  mode: 'cluster',
  hostname: 'redis.example.test',
  hostnames: ['node-1.example.test:6379', 'node-2.example.test:6379'],
  tlsServername: undefined,
  // undefined means "not overridden": booleanConf falls through to its real default (true).
  tlsClusterNodeMode: undefined,
  sentinelRole: undefined,
}));

vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal();
  const redisOverrides = () => ({
    'redis:mode': redisConfig.mode,
    'redis:hostname': redisConfig.hostname,
    'redis:hostnames': redisConfig.hostnames,
    'redis:tls_servername': redisConfig.tlsServername,
    'redis:ca': [],
    'redis:database': 0,
    'redis:port': 6379,
    'redis:nat_map': [],
    'redis:sentinel_master_name': 'mymaster',
    'redis:sentinel_role': redisConfig.sentinelRole,
  });
  return {
    ...actual,
    default: {
      ...actual.default,
      get: (key) => {
        const overrides = redisOverrides();
        return key in overrides ? overrides[key] : actual.default.get(key);
      },
    },
    booleanConf: (key, fallback) => {
      if (key === 'redis:use_ssl') return true;
      if (key === 'redis:tls_cluster_node_mode' && redisConfig.tlsClusterNodeMode !== undefined) {
        return redisConfig.tlsClusterNodeMode;
      }
      return actual.booleanConf(key, fallback);
    },
    configureCA: vi.fn(() => ({ ca: ['test-ca'] })),
  };
});

vi.mock('../../../src/config/credentials', () => ({
  enrichWithRemoteCredentials: vi.fn(async (_service, auth) => auth),
}));

vi.mock('../../../src/schema/schema-relationsRef', () => ({
  schemaRelationsRefDefinition: {
    getAllInputNames: vi.fn(() => ['createdBy', 'objectMarking', 'objectLabel']),
  },
}));

import { logApp } from '../../../src/config/conf';
import { createRedisClient, generateClusterNodes, generateNatMap, readPasswordChangeLimit, reconnectOnReadOnly, removeResolvedRefs } from '../../../src/database/redis';

describe('Redis client creation', () => {
  let client;

  beforeEach(() => {
    redisConfig.mode = 'cluster';
    redisConfig.hostname = 'redis.example.test';
    redisConfig.hostnames = ['node-1.example.test:6379', 'node-2.example.test:6379'];
    redisConfig.tlsServername = undefined;
    redisConfig.tlsClusterNodeMode = undefined;
    redisConfig.sentinelRole = undefined;
    vi.clearAllMocks();
  });

  afterEach(() => {
    client?.disconnect();
  });

  it('should pin the TLS servername in cluster mode by default', async () => {
    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Cluster);
    expect(client.options.redisOptions.tls).toMatchObject({ ca: ['test-ca'] });
    expect(client.options.redisOptions.tls).toHaveProperty('servername');
  });

  it('should use the configured hostname as TLS servername in single mode', async () => {
    redisConfig.mode = 'single';

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Redis);
    expect(client.options.tls).toMatchObject({ ca: ['test-ca'], servername: 'redis.example.test' });
  });

  it('should ignore an explicit redis:tls_servername in cluster mode while tls_cluster_node_mode is true', async () => {
    redisConfig.tlsServername = 'redis-cluster.example.test';
    redisConfig.tlsClusterNodeMode = true;

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Cluster);
    expect(client.options.redisOptions.tls).toMatchObject({ ca: ['test-ca'] });
    expect(client.options.redisOptions.tls).not.toHaveProperty('servername');
  });

  it('should use an explicit TLS servername for every cluster node when tls_cluster_node_mode is disabled', async () => {
    redisConfig.tlsServername = 'redis-cluster.example.test';
    redisConfig.tlsClusterNodeMode = false;

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Cluster);
    expect(client.options.redisOptions.tls).toMatchObject({
      ca: ['test-ca'],
      servername: 'redis-cluster.example.test',
    });
  });

  it('should fall back to redis:hostname as the shared TLS servername when tls_cluster_node_mode is disabled and tls_servername is unset', async () => {
    redisConfig.tlsClusterNodeMode = false;

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Cluster);
    expect(client.options.redisOptions.tls).toMatchObject({
      ca: ['test-ca'],
      servername: 'redis.example.test',
    });
  });

  it('should override the hostname with an explicit TLS servername in single mode', async () => {
    redisConfig.mode = 'single';
    redisConfig.tlsServername = 'redis-service.example.test';

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Redis);
    expect(client.options.tls).toMatchObject({
      ca: ['test-ca'],
      servername: 'redis-service.example.test',
    });
  });

  it('should reconnect on READONLY in sentinel mode', async () => {
    redisConfig.mode = 'sentinel';

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Redis);
    expect(client.options.reconnectOnError).toBe(reconnectOnReadOnly);
  });

  it('should not reconnect on READONLY in sentinel mode with the slave role', async () => {
    redisConfig.mode = 'sentinel';
    redisConfig.sentinelRole = 'slave';

    client = await createRedisClient('test');

    expect(client).toBeInstanceOf(Redis);
    expect(client.options.reconnectOnError).toBeNull();
  });
});

describe('reconnectOnReadOnly', () => {
  it('should reconnect and resend the command on a READONLY error', () => {
    expect(reconnectOnReadOnly(new Error('READONLY You can\'t write against a read only replica.'))).toBe(2);
  });

  it('should not reconnect on other errors', () => {
    expect(reconnectOnReadOnly(new Error('WRONGTYPE Operation against a key holding the wrong kind of value'))).toBe(false);
    expect(reconnectOnReadOnly(new Error('Connection is closed.'))).toBe(false);
  });
});

describe('Redis cluster configuration', () => {
  it('should cluster node configuration correctly generated', () => {
    expect(generateClusterNodes(['localhost:7000', 'localhost:7001'])).toEqual([
      { host: 'localhost', port: 7000 },
      { host: 'localhost', port: 7001 },
    ]);
  });

  it('should cluster nat map configuration correctly generated', () => {
    expect(generateNatMap(['10.0.1.230:30001>203.0.113.73:30001', '10.0.1.231:30001>203.0.113.73:30002'])).toEqual({
      '10.0.1.230:30001': { host: '203.0.113.73', port: 30001 },
      '10.0.1.231:30001': { host: '203.0.113.73', port: 30002 },
    });
  });
});

describe('removeResolvedRefs', () => {
  it('should strip resolved ref fields and INPUT_OBJECTS', () => {
    const instance = {
      id: 'malware-1',
      name: 'MalwareA',
      'created-by': 'identity-1',
      createdBy: { id: 'identity-1' },
      'object-marking': ['marking-1'],
      objectMarking: [{ definition: 'TLP:RED' }],
      objectLabel: [{ value: 'malware' }],
      objects: [{ id: 'obj-1' }],
    };

    expect(removeResolvedRefs(instance)).toEqual({
      id: 'malware-1',
      name: 'MalwareA',
      'created-by': 'identity-1',
      'object-marking': ['marking-1'],
    });
  });

  it('should keep all fields when there are no resolved refs', () => {
    const instance = { id: 'a', name: 'B', description: 'C' };
    expect(removeResolvedRefs(instance)).toEqual(instance);
  });

  it('should strip password hashes from a user before it is broadcast', () => {
    const instance = { id: 'user-1', entity_type: 'User', name: 'Jane', password: '$2b$10$hash', password_history: ['$2b$10$old'] };
    expect(removeResolvedRefs(instance)).toEqual({ id: 'user-1', entity_type: 'User', name: 'Jane' });
  });

  it('should keep a password field on an entity that is not a user', () => {
    const instance = { id: 'smtp-1', entity_type: 'SmtpConfiguration', password: 'kept' };
    expect(removeResolvedRefs(instance)).toEqual(instance);
  });
});

describe('readPasswordChangeLimit', () => {
  const KEY = 'app:password_change:max_attempts';

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('should use a positive integer, including one given as a string by an environment variable', () => {
    expect(readPasswordChangeLimit(KEY, 3, 5)).toBe(3);
    expect(readPasswordChangeLimit(KEY, '10', 5)).toBe(10);
  });

  it('should use the default when the value is not set', () => {
    const warn = vi.spyOn(logApp, 'warn');
    expect(readPasswordChangeLimit(KEY, undefined, 5)).toBe(5);
    expect(readPasswordChangeLimit(KEY, null, 5)).toBe(5);
    expect(warn).not.toHaveBeenCalled();
  });

  it('should warn and use the default for 0, a negative, a decimal or a non numeric value', () => {
    const warn = vi.spyOn(logApp, 'warn');
    [0, '0', -1, 2.5, '', 'abc'].forEach((value) => {
      expect(readPasswordChangeLimit(KEY, value, 5)).toBe(5);
    });
    expect(warn).toHaveBeenCalledTimes(6);
    expect(warn).toHaveBeenCalledWith('[PASSWORD_HISTORY] Ignoring an invalid password change limit, using the default', { key: KEY, value: 0, default: 5 });
  });
});
