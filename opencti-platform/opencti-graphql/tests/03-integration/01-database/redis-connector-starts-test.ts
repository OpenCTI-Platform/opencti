import { afterEach, describe, expect, it } from 'vitest';
import { getClientBase } from '../../../src/database/redis';
import {
  CONNECTOR_STARTS_MAX,
  CONNECTOR_STARTS_TTL_SECONDS,
  connectorStartsKey,
  redisAddConnectorStart,
  redisDeleteConnectorStarts,
  redisGetConnectorsStarts,
} from '../../../src/modules/connector/connector-redis';

const LOOPING_ID = 'connector-starts-test-looping';
const OTHER_ID = 'connector-starts-test-other';
const MINUTE = 60 * 1000;

const readStarts = async (connectorId: string) => (await redisGetConnectorsStarts([connectorId])).get(connectorId);

describe('Redis connector starts', () => {
  afterEach(async () => {
    await redisDeleteConnectorStarts(LOOPING_ID);
    await redisDeleteConnectorStarts(OTHER_ID);
  });

  it('should count 12 starts for a connector registering every 5 minutes for an hour', async () => {
    const reference = Date.now() - MINUTE;
    for (let index = 11; index >= 0; index -= 1) {
      await redisAddConnectorStart(LOOPING_ID, new Date(reference - index * 5 * MINUTE).toISOString());
    }
    await redisAddConnectorStart(OTHER_ID, new Date(reference).toISOString());

    const starts = await redisGetConnectorsStarts([LOOPING_ID, OTHER_ID]);

    expect(starts.get(LOOPING_ID)).toEqual({ startsLastHour: 12, lastStartedAt: new Date(reference).toISOString() });
    expect(starts.get(OTHER_ID)?.startsLastHour).toBe(1);
  });

  it('should no longer count the starts out of the window, and keep the last one known', async () => {
    const lastStart = new Date(Date.now() - 61 * MINUTE).toISOString();
    await redisAddConnectorStart(LOOPING_ID, new Date(Date.now() - 70 * MINUTE).toISOString());
    await redisAddConnectorStart(LOOPING_ID, lastStart);

    expect(await readStarts(LOOPING_ID)).toEqual({ startsLastHour: 0, lastStartedAt: lastStart });
  });

  it('should drop the starts out of the window at each write, and expire', async () => {
    await redisAddConnectorStart(LOOPING_ID, new Date(Date.now() - 70 * MINUTE).toISOString());
    await redisAddConnectorStart(LOOPING_ID, new Date().toISOString());

    const key = connectorStartsKey(LOOPING_ID);
    expect(await getClientBase().zcard(key)).toBe(1);
    const ttl = await getClientBase().ttl(key);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(CONNECTOR_STARTS_TTL_SECONDS);
  });

  it('should count the starts recorded at the same time', async () => {
    const startedAt = new Date().toISOString();
    await Promise.all([redisAddConnectorStart(LOOPING_ID, startedAt), redisAddConnectorStart(LOOPING_ID, startedAt)]);

    expect((await readStarts(LOOPING_ID))?.startsLastHour).toBe(2);
  });

  it('should cap the starts kept, dropping the oldest', async () => {
    const reference = Date.now() - 1000;
    for (let index = CONNECTOR_STARTS_MAX + 4; index >= 0; index -= 1) {
      await redisAddConnectorStart(LOOPING_ID, new Date(reference - index).toISOString());
    }

    expect(await readStarts(LOOPING_ID)).toEqual({ startsLastHour: CONNECTOR_STARTS_MAX, lastStartedAt: new Date(reference).toISOString() });
  });

  it('should leave nothing once deleted', async () => {
    await redisAddConnectorStart(LOOPING_ID, new Date().toISOString());
    await redisDeleteConnectorStarts(LOOPING_ID);

    expect(await getClientBase().exists(connectorStartsKey(LOOPING_ID))).toBe(0);
    expect(await readStarts(LOOPING_ID)).toEqual({ startsLastHour: 0, lastStartedAt: null });
  });
});
