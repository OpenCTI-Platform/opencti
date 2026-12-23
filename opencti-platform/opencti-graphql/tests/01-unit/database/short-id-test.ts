import { afterEach, describe, expect, it, vi } from 'vitest';
import * as engine from '../../../src/database/engine';
import * as redis from '../../../src/database/redis';
import { generateShortId, initShortIdSequences } from '../../../src/database/short-id';
import { ENTITY_TYPE_CONTAINER_REPORT } from '../../../src/schema/stixDomainObject';
import { testContext } from '../../utils/testQuery';

const REDIS_DOWN = new Error('Connection is closed.');
const highestReport = (value: number) => ({ aggregations: { types: { buckets: [{ key: 'report', highest: { value } }] } } });

describe('Short ID generation when a database fails', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('RFC-OCTI-0025/TST-005 should fail when Redis cannot be reached, without reading the stored sequences', async () => {
    vi.spyOn(redis, 'redisSequenceNext').mockRejectedValue(REDIS_DOWN);
    const search = vi.spyOn(engine, 'elRawSearch').mockResolvedValue(highestReport(12));
    await expect(generateShortId(testContext, ENTITY_TYPE_CONTAINER_REPORT)).rejects.toThrow(REDIS_DOWN);
    expect(search).not.toHaveBeenCalled();
  });

  it('RFC-OCTI-0025/TST-005 should fail when Redis is lost before the counter is seeded', async () => {
    vi.spyOn(redis, 'redisSequenceNext').mockResolvedValue(null);
    vi.spyOn(engine, 'elRawSearch').mockResolvedValue(highestReport(12));
    const seed = vi.spyOn(redis, 'redisSequenceNextOrSeed').mockRejectedValue(REDIS_DOWN);
    await expect(generateShortId(testContext, ENTITY_TYPE_CONTAINER_REPORT)).rejects.toThrow(REDIS_DOWN);
    expect(seed).toHaveBeenCalledWith('RPT', 12);
  });

  it('RFC-OCTI-0025/TST-004 should not seed a missing counter when the stored sequences cannot be read', async () => {
    vi.spyOn(redis, 'redisSequenceNext').mockResolvedValue(null);
    vi.spyOn(engine, 'elRawSearch').mockRejectedValue(new Error('Search failed'));
    const seed = vi.spyOn(redis, 'redisSequenceNextOrSeed').mockResolvedValue(1);
    await expect(generateShortId(testContext, ENTITY_TYPE_CONTAINER_REPORT)).rejects.toThrow('Search failed');
    expect(seed).not.toHaveBeenCalled();
  });

  it('RFC-OCTI-0025/TST-004 should fail at startup when the stored sequences cannot be read', async () => {
    vi.spyOn(engine, 'elRawSearch').mockRejectedValue(new Error('Search failed'));
    const raise = vi.spyOn(redis, 'redisSequenceRaiseTo').mockResolvedValue(1);
    await expect(initShortIdSequences(testContext)).rejects.toThrow('Search failed');
    expect(raise).not.toHaveBeenCalled();
  });
});
