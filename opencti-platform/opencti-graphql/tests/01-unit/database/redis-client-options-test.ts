import { afterEach, describe, expect, it, vi } from 'vitest';

const { redisConstructor } = vi.hoisted(() => ({ redisConstructor: vi.fn() }));

vi.mock('ioredis', async (importOriginal) => {
  const actual = await importOriginal<typeof import('ioredis')>();
  class RedisMock {
    constructor(options: unknown) {
      redisConstructor(options);
    }

    on() {
      return this;
    }
  }
  return { ...actual, Redis: RedisMock };
});

import conf, { REDIS_PREFIX } from '../../../src/config/conf';
import { createRedisClient } from '../../../src/database/redis';

describe('redis client options', () => {
  const initialMode = conf.get('redis:mode');

  afterEach(() => {
    conf.set('redis:mode', initialMode);
    redisConstructor.mockClear();
  });

  it('should keep RESP2 and the key prefix in single mode', async () => {
    conf.set('redis:mode', 'single');
    await createRedisClient('test');
    expect(redisConstructor).toHaveBeenCalledWith(expect.objectContaining({ protocol: 2, keyPrefix: REDIS_PREFIX }));
  });

  it('should keep RESP2 and the key prefix in sentinel mode', async () => {
    conf.set('redis:mode', 'sentinel');
    await createRedisClient('test');
    expect(redisConstructor).toHaveBeenCalledWith(expect.objectContaining({ protocol: 2, keyPrefix: REDIS_PREFIX }));
  });
});
