import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { v4 as uuid } from 'uuid';
import { Cluster, type Redis } from 'ioredis';
import {
  createRedisClient,
  getClientBase,
  redisSequenceNext,
  redisSequenceNextOrSeed,
  redisSequenceRaiseTo,
  redisSequenceReserve,
  SEQUENCE_MAX,
  SEQUENCE_RESERVE_MAX,
} from '../../../src/database/redis';
import { REDIS_PREFIX } from '../../../src/config/conf';

/**
 * Build a unique sequence name so that each test uses its own Redis key.
 */
const newSequence = () => `seq-test-${uuid()}`;
const sequenceKey = (name: string) => `sequence:${name}`;
const deleteSequence = (name: string) => getClientBase().del(sequenceKey(name));
/**
 * Run a test on its own sequence name and delete the key in a finally block, even when an assertion fails.
 */
const withSequence = async (test: (name: string) => Promise<void>, name = newSequence()) => {
  try {
    await test(name);
  } finally {
    await deleteSequence(name);
  }
};
const sequenceExists = async (name: string) => (await getClientBase().exists(sequenceKey(name))) === 1;
// A copy of the base client with another key prefix (Cluster.duplicate takes the startup nodes first)
const duplicateWithPrefix = (keyPrefix: string): Cluster | Redis => {
  const client = getClientBase();
  return client instanceof Cluster ? client.duplicate(undefined, { keyPrefix }) : client.duplicate({ keyPrefix });
};

describe('RFC-OCTI-0025/TST-003 Redis sequence', () => {
  describe('next', () => {
    it('should return null and not create a missing counter', () => withSequence(async (name) => {
      expect(await redisSequenceNext(name)).toBeNull();
      expect(await sequenceExists(name)).toBe(false);
    }));

    it('should increment a counter at 0', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 0);
      expect(await redisSequenceNext(name)).toBe(1);
    }));

    it('should increment an existing counter', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 41);
      expect(await redisSequenceNext(name)).toBe(42);
      expect(await redisSequenceNext(name)).toBe(43);
    }));

    it('should refuse to go past the safe integer range', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER);
      await expect(redisSequenceNext(name)).rejects.toThrow(/sequence overflow/);
      expect(await redisSequenceRaiseTo(name, 0)).toBe(Number.MAX_SAFE_INTEGER);
    }));
  });

  describe('nextOrSeed', () => {
    it('should seed a missing counter at the floor and return floor + 1', () => withSequence(async (name) => {
      expect(await redisSequenceNextOrSeed(name, 1203)).toBe(1204);
      expect(await redisSequenceNextOrSeed(name, 1203)).toBe(1205);
    }));

    it('should seed a missing counter at 0 and return 1', () => withSequence(async (name) => {
      expect(await redisSequenceNextOrSeed(name, 0)).toBe(1);
    }));

    it('should ignore the floor when the counter exists', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 10);
      expect(await redisSequenceNextOrSeed(name, 500)).toBe(11);
      expect(await redisSequenceNextOrSeed(name, 2)).toBe(12);
    }));

    it('should give distinct values to 200 concurrent first calls', () => withSequence(async (name) => {
      const floor = 300;
      const values = await Promise.all(Array.from({ length: 200 }, () => redisSequenceNextOrSeed(name, floor)));
      expect(new Set(values).size).toBe(200);
      expect(Math.min(...values)).toBe(floor + 1);
      expect(Math.max(...values)).toBe(floor + 200);
    }));

    it('should not create the counter when the seed would overflow', () => withSequence(async (name) => {
      await expect(redisSequenceNextOrSeed(name, Number.MAX_SAFE_INTEGER)).rejects.toThrow(/sequence overflow/);
      expect(await sequenceExists(name)).toBe(false);
    }));

    it('should refuse to go past the safe integer range on an existing counter', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER);
      await expect(redisSequenceNextOrSeed(name, 0)).rejects.toThrow(/sequence overflow/);
      expect(await getClientBase().get(sequenceKey(name))).toBe(String(Number.MAX_SAFE_INTEGER));
    }));
  });

  describe('reserve', () => {
    it('should return null and not create a missing counter', () => withSequence(async (name) => {
      expect(await redisSequenceReserve(name, 5)).toBeNull();
      expect(await sequenceExists(name)).toBe(false);
    }));

    it('should reserve from a counter at 0', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 0);
      expect(await redisSequenceReserve(name, 3)).toEqual({ first: 1, last: 3 });
    }));

    it('should return contiguous blocks', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 7);
      expect(await redisSequenceReserve(name, 1)).toEqual({ first: 8, last: 8 });
      expect(await redisSequenceReserve(name, 10)).toEqual({ first: 9, last: 18 });
      expect(await redisSequenceReserve(name, SEQUENCE_RESERVE_MAX)).toEqual({ first: 19, last: 18 + SEQUENCE_RESERVE_MAX });
      expect(await redisSequenceNext(name)).toBe(19 + SEQUENCE_RESERVE_MAX);
    }));

    it.each([0, -1, 1.5, SEQUENCE_RESERVE_MAX + 1, Number.NaN])('should reject the count %s', (count) => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 5);
      await expect(redisSequenceReserve(name, count)).rejects.toThrow('Sequence reserve count must be an integer between 1 and the maximum');
      expect(await redisSequenceRaiseTo(name, 0)).toBe(5);
    }));
  });

  describe('raiseTo', () => {
    it('should create, raise and never lower the counter', () => withSequence(async (name) => {
      expect(await redisSequenceRaiseTo(name, 0)).toBe(0);
      expect(await sequenceExists(name)).toBe(true);
      expect(await redisSequenceRaiseTo(name, 50)).toBe(50);
      expect(await redisSequenceRaiseTo(name, 20)).toBe(50);
      expect(await redisSequenceRaiseTo(name, 50)).toBe(50);
      expect(await redisSequenceNext(name)).toBe(51);
      expect(await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
    }));
  });

  describe('input validation', () => {
    it.each([-1, 12.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN, Number.POSITIVE_INFINITY])('should reject the floor %s', (floor) => withSequence(async (name) => {
      const message = 'Sequence value must be a non negative safe integer';
      await expect(redisSequenceRaiseTo(name, floor)).rejects.toThrow(message);
      await expect(redisSequenceNextOrSeed(name, floor)).rejects.toThrow(message);
      expect(await sequenceExists(name)).toBe(false);
    }));

    it('should accept a name made of letters, digits, "_", "." and "-"', () => withSequence(async (name) => {
      expect(name.length).toBe(64);
      expect(await redisSequenceRaiseTo(name, 2)).toBe(2);
      expect(await redisSequenceNext(name)).toBe(3);
    }, `Case-Rfi_v1.${'x'.repeat(52)}`));

    it.each(['', '   ', 'Case-Rfi ', ' Case-Rfi', 'Case Rfi', 'a'.repeat(65), '{tag}', 'case:rfi', 'case*', 'casé', 'case\n'])('should reject the sequence name "%s"', async (name) => {
      const message = 'Sequence name must be 1 to 64 letters, digits, "_", "." or "-"';
      await expect(redisSequenceNext(name)).rejects.toThrow(message);
      await expect(redisSequenceNextOrSeed(name, 0)).rejects.toThrow(message);
      await expect(redisSequenceReserve(name, 1)).rejects.toThrow(message);
      await expect(redisSequenceRaiseTo(name, 0)).rejects.toThrow(message);
    });

    it.each(['12.5', '-5', '', 'abc', '007', '9007199254740992', '12345678901234567'])('should reject the stored value "%s"', (stored) => withSequence(async (name) => {
      await getClientBase().set(sequenceKey(name), stored);
      const message = /sequence value is not a non negative safe integer/;
      await expect(redisSequenceNext(name)).rejects.toThrow(message);
      await expect(redisSequenceNextOrSeed(name, 1)).rejects.toThrow(message);
      await expect(redisSequenceReserve(name, 1)).rejects.toThrow(message);
      await expect(redisSequenceRaiseTo(name, 20)).rejects.toThrow(message);
      expect(await getClientBase().get(sequenceKey(name))).toBe(stored);
    }));

    it('should raise WRONGTYPE on a key of another type', () => withSequence(async (name) => {
      await getClientBase().lpush(sequenceKey(name), 'a');
      await expect(redisSequenceNext(name)).rejects.toThrow(/WRONGTYPE/);
      await expect(redisSequenceNextOrSeed(name, 1)).rejects.toThrow(/WRONGTYPE/);
      await expect(redisSequenceReserve(name, 1)).rejects.toThrow(/WRONGTYPE/);
      await expect(redisSequenceRaiseTo(name, 1)).rejects.toThrow(/WRONGTYPE/);
      expect(await getClientBase().type(sequenceKey(name))).toBe('list');
    }));
  });

  it('should store the counter under the platform key prefix with every function', async () => {
    expect(REDIS_PREFIX).not.toEqual('');
    // A client without key prefix sees the raw keys
    const raw = duplicateWithPrefix('');
    const expectRawValue = async (name: string, value: number) => {
      expect(await raw.exists(sequenceKey(name))).toBe(0);
      expect(await raw.get(`${REDIS_PREFIX}${sequenceKey(name)}`)).toBe(String(value));
    };
    try {
      await withSequence(async (seeded) => {
        await redisSequenceNextOrSeed(seeded, 10);
        await expectRawValue(seeded, 11);
      });
      await withSequence(async (name) => {
        await redisSequenceRaiseTo(name, 3);
        await expectRawValue(name, 3);
        await redisSequenceNext(name);
        await expectRawValue(name, 4);
        await redisSequenceReserve(name, 2);
        await expectRawValue(name, 6);
        await redisSequenceNextOrSeed(name, 0);
        await expectRawValue(name, 7);
      });
    } finally {
      await raw.quit();
    }
  });

  it('should use the given client with every function', async () => {
    // A client with another key prefix: the counter must land under that prefix, not the platform one
    const other = duplicateWithPrefix(`test_${uuid()}:`);
    const seeded = newSequence();
    const name = newSequence();
    try {
      expect(await redisSequenceNextOrSeed(seeded, 10, other)).toBe(11);
      expect(await redisSequenceRaiseTo(name, 3, other)).toBe(3);
      expect(await redisSequenceNext(name, other)).toBe(4);
      expect(await redisSequenceReserve(name, 2, other)).toEqual({ first: 5, last: 6 });
      expect(await other.get(sequenceKey(seeded))).toBe('11');
      expect(await other.get(sequenceKey(name))).toBe('6');
      expect(await sequenceExists(seeded)).toBe(false);
      expect(await sequenceExists(name)).toBe(false);
    } finally {
      // One DEL per key: two keys may sit in different cluster slots (CROSSSLOT)
      try {
        await other.del(sequenceKey(seeded));
        await other.del(sequenceKey(name));
      } finally {
        await other.quit();
      }
    }
  });

  it('should throw when a script that must return a value returns nothing', async () => {
    // A client whose scripts return nil: nextOrSeed and raiseTo must not hand back null as a number
    const silent = { eval: async () => null } as unknown as Redis;
    const name = newSequence();
    await expect(redisSequenceNextOrSeed(name, 0, silent)).rejects.toThrow('Redis sequence script returned no value');
    await expect(redisSequenceRaiseTo(name, 0, silent)).rejects.toThrow('Redis sequence script returned no value');
    expect(await redisSequenceNext(name, silent)).toBeNull();
  });

  describe('concurrency across connections', () => {
    const CLIENTS = 4;
    const OPERATIONS = 150;
    let clients: Array<Cluster | Redis> = [];

    beforeAll(async () => {
      clients = await Promise.all(Array.from({ length: CLIENTS }, (_, i) => createRedisClient(`sequence-test-${i}`)));
    });

    afterAll(async () => {
      await Promise.allSettled(clients.map((client) => client.quit()));
    });

    it('should seed a missing counter once when connections call nextOrSeed in parallel', () => withSequence(async (name) => {
      const floor = 1203;
      const perClient = 25;
      const results = await Promise.all(clients.map((client) => Promise.all(
        Array.from({ length: perClient }, () => redisSequenceNextOrSeed(name, floor, client)),
      )));
      const values = results.flat().sort((a, b) => a - b);
      expect(values).toEqual(Array.from({ length: CLIENTS * perClient }, (_, i) => floor + 1 + i));
    }));

    it('should never return a value twice when mixing next, reserve and raiseTo', () => withSequence(async (name) => {
      await redisSequenceRaiseTo(name, 0);
      const floors: number[] = [];
      const run = async (client: Cluster | Redis, index: number) => {
        const allocated: number[] = [];
        let previous = 0;
        for (let op = 0; op < OPERATIONS; op += 1) {
          const kind = (op + index) % 3;
          if (kind === 0) {
            const value = await redisSequenceNext(name, client) as number;
            expect(value).toBeGreaterThan(previous);
            allocated.push(value);
            previous = value;
          } else if (kind === 1) {
            const count = (op % 5) + 1;
            const block = await redisSequenceReserve(name, count, client) as { first: number; last: number };
            expect(block.last - block.first + 1).toBe(count);
            expect(block.first).toBeGreaterThan(previous);
            for (let value = block.first; value <= block.last; value += 1) {
              allocated.push(value);
            }
            previous = block.last;
          } else {
            const floor = previous + ((op * 7 + index) % 20);
            floors.push(floor);
            const value = await redisSequenceRaiseTo(name, floor, client);
            expect(value).toBeGreaterThanOrEqual(Math.max(previous, floor));
            previous = value;
          }
        }
        return allocated;
      };
      const results = await Promise.all(clients.map((client, index) => run(client, index)));
      const allocated = results.flat();
      expect(new Set(allocated).size).toBe(allocated.length);
      const final = await redisSequenceRaiseTo(name, 0);
      expect(final).toBeGreaterThanOrEqual(Math.max(...allocated));
      expect(final).toBeGreaterThanOrEqual(Math.max(...floors));
    }));
  });
});

describe('RFC-OCTI-0025/TST-051 Redis sequence at the integer limit', () => {
  const storedValue = (name: string) => getClientBase().get(sequenceKey(name));

  it('should use the limit of the Elasticsearch integer type', () => {
    expect(SEQUENCE_MAX).toBe(2147483647);
  });

  it('should give the limit, then refuse next, nextOrSeed and reserve without changing the counter', () => withSequence(async (name) => {
    await redisSequenceRaiseTo(name, SEQUENCE_MAX - 1);
    expect(await redisSequenceNext(name)).toBe(SEQUENCE_MAX);
    await expect(redisSequenceNext(name)).rejects.toThrow(/sequence overflow/);
    await expect(redisSequenceNextOrSeed(name, 0)).rejects.toThrow(/sequence overflow/);
    await expect(redisSequenceReserve(name, 1)).rejects.toThrow(/sequence overflow/);
    expect(await storedValue(name)).toBe(String(SEQUENCE_MAX));
  }));

  it('should refuse a block that ends past the limit and accept one that ends at it', () => withSequence(async (name) => {
    await redisSequenceRaiseTo(name, SEQUENCE_MAX - 2);
    await expect(redisSequenceReserve(name, 3)).rejects.toThrow(/sequence overflow/);
    expect(await storedValue(name)).toBe(String(SEQUENCE_MAX - 2));
    expect(await redisSequenceReserve(name, 2)).toEqual({ first: SEQUENCE_MAX - 1, last: SEQUENCE_MAX });
  }));

  it('should seed a missing counter up to the limit, and not create it past the limit', () => withSequence(async (name) => {
    await expect(redisSequenceNextOrSeed(name, SEQUENCE_MAX)).rejects.toThrow(/sequence overflow/);
    expect(await sequenceExists(name)).toBe(false);
    expect(await redisSequenceNextOrSeed(name, SEQUENCE_MAX - 1)).toBe(SEQUENCE_MAX);
  }));
});
