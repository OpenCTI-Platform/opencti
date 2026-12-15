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
  SEQUENCE_RESERVE_MAX,
} from '../../../src/database/redis';
import { REDIS_PREFIX } from '../../../src/config/conf';

/**
 * Build a unique sequence name so that each test uses its own Redis key.
 */
const newSequence = () => `seq-test-${uuid()}`;
const sequenceKey = (name: string) => `sequence:${name}`;
const deleteSequence = (name: string) => getClientBase().del(sequenceKey(name));
const sequenceExists = async (name: string) => (await getClientBase().exists(sequenceKey(name))) === 1;
// A copy of the base client with another key prefix (Cluster.duplicate takes the startup nodes first)
const duplicateWithPrefix = (keyPrefix: string): Cluster | Redis => {
  const client = getClientBase();
  return client instanceof Cluster ? client.duplicate(undefined, { keyPrefix }) : client.duplicate({ keyPrefix });
};

describe('Redis sequence', () => {
  describe('next', () => {
    it('should return null and not create a missing counter', async () => {
      const name = newSequence();
      expect(await redisSequenceNext(name)).toBeNull();
      expect(await sequenceExists(name)).toBe(false);
    });

    it('should increment a counter at 0', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, 0);
      expect(await redisSequenceNext(name)).toBe(1);
      await deleteSequence(name);
    });

    it('should increment an existing counter', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, 41);
      expect(await redisSequenceNext(name)).toBe(42);
      expect(await redisSequenceNext(name)).toBe(43);
      await deleteSequence(name);
    });

    it('should refuse to go past the safe integer range', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER);
      await expect(redisSequenceNext(name)).rejects.toThrow(/sequence overflow/);
      expect(await redisSequenceRaiseTo(name, 0)).toBe(Number.MAX_SAFE_INTEGER);
      await deleteSequence(name);
    });
  });

  describe('nextOrSeed', () => {
    it('should seed a missing counter at the floor and return floor + 1', async () => {
      const name = newSequence();
      expect(await redisSequenceNextOrSeed(name, 1203)).toBe(1204);
      expect(await redisSequenceNextOrSeed(name, 1203)).toBe(1205);
      await deleteSequence(name);
    });

    it('should seed a missing counter at 0 and return 1', async () => {
      const name = newSequence();
      expect(await redisSequenceNextOrSeed(name, 0)).toBe(1);
      await deleteSequence(name);
    });

    it('should ignore the floor when the counter exists', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, 10);
      expect(await redisSequenceNextOrSeed(name, 500)).toBe(11);
      expect(await redisSequenceNextOrSeed(name, 2)).toBe(12);
      await deleteSequence(name);
    });

    it('should give distinct values to 200 concurrent first calls', async () => {
      const name = newSequence();
      const floor = 300;
      const values = await Promise.all(Array.from({ length: 200 }, () => redisSequenceNextOrSeed(name, floor)));
      expect(new Set(values).size).toBe(200);
      expect(Math.min(...values)).toBe(floor + 1);
      expect(Math.max(...values)).toBe(floor + 200);
      await deleteSequence(name);
    });

    it('should not create the counter when the seed would overflow', async () => {
      const name = newSequence();
      await expect(redisSequenceNextOrSeed(name, Number.MAX_SAFE_INTEGER)).rejects.toThrow(/sequence overflow/);
      expect(await sequenceExists(name)).toBe(false);
    });

    it('should refuse to go past the safe integer range on an existing counter', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER);
      await expect(redisSequenceNextOrSeed(name, 0)).rejects.toThrow(/sequence overflow/);
      expect(await getClientBase().get(sequenceKey(name))).toBe(String(Number.MAX_SAFE_INTEGER));
      await deleteSequence(name);
    });
  });

  describe('reserve', () => {
    it('should return null and not create a missing counter', async () => {
      const name = newSequence();
      expect(await redisSequenceReserve(name, 5)).toBeNull();
      expect(await sequenceExists(name)).toBe(false);
    });

    it('should reserve from a counter at 0', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, 0);
      expect(await redisSequenceReserve(name, 3)).toEqual({ first: 1, last: 3 });
      await deleteSequence(name);
    });

    it('should return contiguous blocks', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, 7);
      expect(await redisSequenceReserve(name, 1)).toEqual({ first: 8, last: 8 });
      expect(await redisSequenceReserve(name, 10)).toEqual({ first: 9, last: 18 });
      expect(await redisSequenceReserve(name, SEQUENCE_RESERVE_MAX)).toEqual({ first: 19, last: 18 + SEQUENCE_RESERVE_MAX });
      expect(await redisSequenceNext(name)).toBe(19 + SEQUENCE_RESERVE_MAX);
      await deleteSequence(name);
    });

    it.each([0, -1, 1.5, SEQUENCE_RESERVE_MAX + 1, Number.NaN])('should reject the count %s', async (count) => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, 5);
      await expect(redisSequenceReserve(name, count)).rejects.toThrow('Sequence reserve count must be an integer between 1 and the maximum');
      expect(await redisSequenceRaiseTo(name, 0)).toBe(5);
      await deleteSequence(name);
    });

    it('should refuse to go past the safe integer range', async () => {
      const name = newSequence();
      await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER - 1);
      await expect(redisSequenceReserve(name, 2)).rejects.toThrow(/sequence overflow/);
      expect(await redisSequenceReserve(name, 1)).toEqual({ first: Number.MAX_SAFE_INTEGER, last: Number.MAX_SAFE_INTEGER });
      await deleteSequence(name);
    });
  });

  describe('raiseTo', () => {
    it('should create, raise and never lower the counter', async () => {
      const name = newSequence();
      expect(await redisSequenceRaiseTo(name, 0)).toBe(0);
      expect(await sequenceExists(name)).toBe(true);
      expect(await redisSequenceRaiseTo(name, 50)).toBe(50);
      expect(await redisSequenceRaiseTo(name, 20)).toBe(50);
      expect(await redisSequenceRaiseTo(name, 50)).toBe(50);
      expect(await redisSequenceNext(name)).toBe(51);
      expect(await redisSequenceRaiseTo(name, Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
      await deleteSequence(name);
    });
  });

  describe('input validation', () => {
    it.each([-1, 12.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN, Number.POSITIVE_INFINITY])('should reject the floor %s', async (floor) => {
      const name = newSequence();
      const message = 'Sequence value must be a non negative safe integer';
      await expect(redisSequenceRaiseTo(name, floor)).rejects.toThrow(message);
      await expect(redisSequenceNextOrSeed(name, floor)).rejects.toThrow(message);
      expect(await sequenceExists(name)).toBe(false);
    });

    it('should accept a name made of letters, digits, "_", "." and "-"', async () => {
      const name = `Case-Rfi_v1.${'x'.repeat(52)}`;
      expect(name.length).toBe(64);
      expect(await redisSequenceRaiseTo(name, 2)).toBe(2);
      expect(await redisSequenceNext(name)).toBe(3);
      await deleteSequence(name);
    });

    it.each(['', '   ', 'Case-Rfi ', ' Case-Rfi', 'Case Rfi', 'a'.repeat(65), '{tag}', 'case:rfi', 'case*', 'casé', 'case\n'])('should reject the sequence name "%s"', async (name) => {
      const message = 'Sequence name must be 1 to 64 letters, digits, "_", "." or "-"';
      await expect(redisSequenceNext(name)).rejects.toThrow(message);
      await expect(redisSequenceNextOrSeed(name, 0)).rejects.toThrow(message);
      await expect(redisSequenceReserve(name, 1)).rejects.toThrow(message);
      await expect(redisSequenceRaiseTo(name, 0)).rejects.toThrow(message);
    });

    it.each(['12.5', '-5', '', 'abc', '007', '9007199254740992', '12345678901234567'])('should reject the stored value "%s"', async (stored) => {
      const name = newSequence();
      await getClientBase().set(sequenceKey(name), stored);
      const message = /sequence value is not a non negative safe integer/;
      await expect(redisSequenceNext(name)).rejects.toThrow(message);
      await expect(redisSequenceNextOrSeed(name, 1)).rejects.toThrow(message);
      await expect(redisSequenceReserve(name, 1)).rejects.toThrow(message);
      await expect(redisSequenceRaiseTo(name, 20)).rejects.toThrow(message);
      expect(await getClientBase().get(sequenceKey(name))).toBe(stored);
      await deleteSequence(name);
    });

    it('should raise WRONGTYPE on a key of another type', async () => {
      const name = newSequence();
      await getClientBase().lpush(sequenceKey(name), 'a');
      await expect(redisSequenceNext(name)).rejects.toThrow(/WRONGTYPE/);
      await expect(redisSequenceNextOrSeed(name, 1)).rejects.toThrow(/WRONGTYPE/);
      await expect(redisSequenceReserve(name, 1)).rejects.toThrow(/WRONGTYPE/);
      await expect(redisSequenceRaiseTo(name, 1)).rejects.toThrow(/WRONGTYPE/);
      expect(await getClientBase().type(sequenceKey(name))).toBe('list');
      await deleteSequence(name);
    });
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
      const seeded = newSequence();
      await redisSequenceNextOrSeed(seeded, 10);
      await expectRawValue(seeded, 11);
      const name = newSequence();
      await redisSequenceRaiseTo(name, 3);
      await expectRawValue(name, 3);
      await redisSequenceNext(name);
      await expectRawValue(name, 4);
      await redisSequenceReserve(name, 2);
      await expectRawValue(name, 6);
      await redisSequenceNextOrSeed(name, 0);
      await expectRawValue(name, 7);
      await deleteSequence(seeded);
      await deleteSequence(name);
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

    it('should seed a missing counter once when connections call nextOrSeed in parallel', async () => {
      const name = newSequence();
      const floor = 1203;
      const perClient = 25;
      try {
        const results = await Promise.all(clients.map((client) => Promise.all(
          Array.from({ length: perClient }, () => redisSequenceNextOrSeed(name, floor, client)),
        )));
        const values = results.flat().sort((a, b) => a - b);
        expect(values).toEqual(Array.from({ length: CLIENTS * perClient }, (_, i) => floor + 1 + i));
      } finally {
        await deleteSequence(name);
      }
    });

    it('should never return a value twice when mixing next, reserve and raiseTo', async () => {
      const name = newSequence();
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
      await deleteSequence(name);
    });
  });
});
