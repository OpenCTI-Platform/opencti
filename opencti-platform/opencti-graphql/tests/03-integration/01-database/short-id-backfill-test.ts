import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { logApp } from '../../../src/config/conf';
import { DATA_SANITY_MANAGER_USER } from '../../../src/utils/access';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { addCaseRft } from '../../../src/modules/case/case-rft/case-rft-domain';
import { ENTITY_TYPE_CONTAINER_CASE_RFT } from '../../../src/modules/case/case-rft/case-rft-types';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { deleteElementById } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import * as engine from '../../../src/database/engine';
import { elFindByIds, elRawDelete, elRawIndex, elRawUpdateByQuery } from '../../../src/database/engine';
import { INDEX_INFERRED_ENTITIES, READ_INDEX_DELETED_OBJECTS, READ_INDEX_INFERRED_ENTITIES, READ_INDEX_STIX_DOMAIN_OBJECTS } from '../../../src/database/utils';
import * as redis from '../../../src/database/redis';
import { fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import { getClientBase, redisDeleteShortIdBackfill, redisGetShortIdBackfill, redisSetShortIdBackfill, SEQUENCE_MAX } from '../../../src/database/redis';
import { backfillShortIds, initShortIdBackfill } from '../../../src/database/short-id-backfill';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// The entities created before the feature get their short ID from the backfill: values reserved at the start of the
// platform, given oldest created first by the short ID backfill operation of the Data Sanity manager. Tested on Case-Rft (RFT).

const SHORT_ID = 'x_opencti_short_id';
const SHORT_ID_SEQUENCE = 'x_opencti_short_id_sequence';
const PREFIX = 'RFT';
const BATCH_SIZE = 2;

const createdIds: string[] = [];
const createRft = async (name: string, context: AuthContext = testContext) => {
  // A distinct created_at for each entity: the backfill numbers them in their creation order
  await new Promise((resolve) => {
    setTimeout(resolve, 5);
  });
  const rft = await addCaseRft(context, ADMIN_USER, { name: `${name} ${Date.now()}` });
  if (!context.draft_context) {
    createdIds.push(rft.id);
  }
  return rft;
};

// An entity created before the feature: its short ID fields are removed in the index (live or trash)
const forgetShortIds = async (ids: string[]) => {
  await elRawUpdateByQuery({
    index: [READ_INDEX_STIX_DOMAIN_OBJECTS, READ_INDEX_DELETED_OBJECTS],
    refresh: true,
    conflicts: 'proceed',
    body: {
      script: { source: `ctx._source.remove('${SHORT_ID}'); ctx._source.remove('${SHORT_ID_SEQUENCE}');` },
      query: { terms: { 'internal_id.keyword': ids } },
    },
  });
};

// Live or in the trash
const loadShortId = async (id: string) => {
  const [element] = await elFindByIds(testContext, ADMIN_USER, [id], { indices: [READ_INDEX_STIX_DOMAIN_OBJECTS, READ_INDEX_DELETED_OBJECTS] }) as Record<string, any>[];
  return { shortId: element[SHORT_ID], sequence: element[SHORT_ID_SEQUENCE] };
};

const runBackfill = (signal?: AbortSignal) => backfillShortIds(testContext, DATA_SANITY_MANAGER_USER, { batchSize: BATCH_SIZE, signal });

// The counter is removed (Redis flushed or evicted) between the moment it is raised and the first reservation
const loseCounterOnce = () => {
  const originalReserve = redis.redisSequenceReserve;
  return vi.spyOn(redis, 'redisSequenceReserve').mockImplementationOnce(async (...args) => {
    await getClientBase().del(`sequence:${PREFIX}`);
    return originalReserve(...args);
  });
};

describe('RFC-OCTI-0025/TST-012 Short ID backfill', () => {
  beforeAll(async () => {
    // Every Case-Rft of earlier tests is numbered at creation: only the ones of this file are backfilled
    await runBackfill();
    await redisDeleteShortIdBackfill(PREFIX);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    await redisDeleteShortIdBackfill(PREFIX);
    for (let i = 0; i < createdIds.length; i += 1) {
      const existing = await storeLoadById(testContext, ADMIN_USER, createdIds[i], ENTITY_TYPE_CONTAINER_CASE_RFT);
      if (existing) {
        await stixDomainObjectDelete(testContext, ADMIN_USER, createdIds[i], ENTITY_TYPE_CONTAINER_CASE_RFT);
      }
    }
  });

  it('should number the existing entities oldest first, the trash included, before the new ones', async () => {
    const oldest = await createRft('Backfill oldest');
    const middle = await createRft('Backfill middle');
    const trashed = await createRft('Backfill trashed');
    await stixDomainObjectDelete(testContext, ADMIN_USER, trashed.id, ENTITY_TYPE_CONTAINER_CASE_RFT);
    await forgetShortIds([oldest.id, middle.id, trashed.id]);
    expect(await loadShortId(trashed.id)).toEqual({ shortId: undefined, sequence: undefined });

    // Start of the platform: one value reserved for each entity without short ID
    await initShortIdBackfill(testContext);
    const state = await redisGetShortIdBackfill(PREFIX);
    expect(state?.blocks.reduce((total, block) => total + block.last - block.first + 1, 0)).toBe(3);
    // A new entity is numbered after the reserved values, even before the backfill runs
    const created = await createRft('Backfill created after start');
    const { sequence: createdSequence } = await loadShortId(created.id);
    expect(createdSequence).toBeGreaterThan(state!.blocks[state!.blocks.length - 1].last);

    const results = await runBackfill();
    expect(results[PREFIX]).toEqual({ numbered: 3, batches: 2, stopped: false });
    const numbered = await Promise.all([oldest, middle, trashed].map((element) => loadShortId(element.id)));
    numbered.forEach(({ shortId, sequence }) => {
      expect(shortId).toBe(`${PREFIX}-${sequence}`);
      expect(sequence).toBeLessThan(createdSequence);
    });
    expect(numbered.map(({ sequence }) => sequence)).toEqual([...numbered.map(({ sequence }) => sequence)].sort((a, b) => a - b));
    expect(new Set(numbered.map(({ sequence }) => sequence)).size).toBe(3);
    // Done: the state is removed
    expect(await redisGetShortIdBackfill(PREFIX)).toBeNull();
  });

  it('should change nothing on a second run', async () => {
    const rft = await createRft('Backfill second run');
    const before = await loadShortId(rft.id);
    expect((await runBackfill())[PREFIX]).toBeUndefined();
    expect(await loadShortId(rft.id)).toEqual(before);
  });

  it('should give no short ID in a draft', async () => {
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: `Backfill draft ${Date.now()}` });
    const draftContext = { ...testContext, draft_context: draft.id };
    try {
      const inDraft = await createRft('Backfill in draft', draftContext);
      await runBackfill();
      const element = await storeLoadById<BasicStoreEntity>(draftContext, ADMIN_USER, inDraft.id, ENTITY_TYPE_CONTAINER_CASE_RFT) as Record<string, any>;
      expect(element[SHORT_ID]).toBeUndefined();
      expect(element[SHORT_ID_SEQUENCE]).toBeUndefined();
    } finally {
      await deleteElementById(testContext, ADMIN_USER, draft.id, ENTITY_TYPE_DRAFT_WORKSPACE);
    }
  });

  it('should number an entity without reservation above every stored short ID', async () => {
    const latest = await createRft('Backfill straggler latest');
    const straggler = await createRft('Backfill straggler');
    const { sequence: highest } = await loadShortId(latest.id);
    // Created by a node without the feature, after the start of the platform: no value was reserved for it
    await forgetShortIds([straggler.id]);
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 1, batches: 1, stopped: false });
    expect((await loadShortId(straggler.id)).sequence).toBeGreaterThan(highest);
  });

  it('should drop a stale state instead of giving a value twice', async () => {
    const used = await createRft('Backfill stale used');
    const straggler = await createRft('Backfill stale straggler');
    const { sequence: usedSequence } = await loadShortId(used.id);
    await forgetShortIds([straggler.id]);
    // A state restored from an old Redis backup: its value was given since
    await redisSetShortIdBackfill(PREFIX, { blocks: [{ first: usedSequence, last: usedSequence }] });
    expect((await runBackfill())[PREFIX].numbered).toBe(1);
    expect((await loadShortId(straggler.id)).sequence).toBeGreaterThan(usedSequence);
    expect(await redisGetShortIdBackfill(PREFIX)).toBeNull();
  });

  it('should ignore an unreadable state', async () => {
    const latest = await createRft('Backfill unreadable latest');
    const straggler = await createRft('Backfill unreadable straggler');
    const { sequence: highest } = await loadShortId(latest.id);
    await forgetShortIds([straggler.id]);
    await getClientBase().set(`short_id_backfill:${PREFIX}`, 'not a state');
    expect(await redisGetShortIdBackfill(PREFIX)).toBeNull();
    // Dropped: it does not prevent a reservation at the next start
    expect(await getClientBase().exists(`short_id_backfill:${PREFIX}`)).toBe(0);
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 1, batches: 1, stopped: false });
    expect((await loadShortId(straggler.id)).sequence).toBeGreaterThan(highest);
  });

  it('should send no stream event and keep updated_at', async () => {
    const rft = await createRft('Backfill silent');
    await forgetShortIds([rft.id]);
    const before = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, rft.id, ENTITY_TYPE_CONTAINER_CASE_RFT);
    const { lastEventId } = await fetchStreamInfo();
    expect((await runBackfill())[PREFIX].numbered).toBe(1);
    const after = await storeLoadById<BasicStoreEntity>(testContext, ADMIN_USER, rft.id, ENTITY_TYPE_CONTAINER_CASE_RFT);
    expect((await loadShortId(rft.id)).sequence).toBeDefined();
    expect(after.updated_at).toEqual(before.updated_at);
    expect((await fetchStreamInfo()).lastEventId).toBe(lastEventId);
  });

  it('should not number an inferred entity', async () => {
    const id = uuidv4();
    const document = { internal_id: id, entity_type: ENTITY_TYPE_CONTAINER_CASE_RFT, created_at: new Date().toISOString() };
    await elRawIndex({ index: INDEX_INFERRED_ENTITIES, id, refresh: true, body: document });
    try {
      expect((await runBackfill())[PREFIX]).toBeUndefined();
      const [element] = await elFindByIds(testContext, ADMIN_USER, [id], { indices: [READ_INDEX_INFERRED_ENTITIES] }) as Record<string, any>[];
      expect(element.internal_id).toBe(id);
      expect(element[SHORT_ID]).toBeUndefined();
    } finally {
      await elRawDelete({ index: INDEX_INFERRED_ENTITIES, id, refresh: true });
    }
  });

  it('should stop between two batches when the lock is lost, and go on with the reserved values', async () => {
    const elements = [await createRft('Backfill stop 1'), await createRft('Backfill stop 2'), await createRft('Backfill stop 3')];
    await forgetShortIds(elements.map((element) => element.id));
    await initShortIdBackfill(testContext);
    const [reserved] = (await redisGetShortIdBackfill(PREFIX))!.blocks;
    // The lock is lost while the first batch is written
    const controller = new AbortController();
    const originalBulk = engine.elBulk;
    vi.spyOn(engine, 'elBulk').mockImplementationOnce(async (...args) => {
      controller.abort(new Error('lock lost'));
      return originalBulk(...args);
    });
    await expect(runBackfill(controller.signal)).rejects.toThrowError('lock lost');
    const sequences = async () => (await Promise.all(elements.map((element) => loadShortId(element.id)))).map(({ sequence }) => sequence);
    expect(await sequences()).toEqual([reserved.first, reserved.first + 1, undefined]);
    expect(await redisGetShortIdBackfill(PREFIX)).toEqual({ blocks: [{ first: reserved.last, last: reserved.last }] });

    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 1, batches: 1, stopped: false });
    expect(await sequences()).toEqual([reserved.first, reserved.first + 1, reserved.last]);
  });

  it('should start and warn when a type cannot be reserved, without preventing the other types', async () => {
    const rft = await createRft('Backfill failed reservation');
    await forgetShortIds([rft.id]);
    const warn = vi.spyOn(logApp, 'warn');
    const warnedPrefixes = () => warn.mock.calls.filter(([message]) => message.startsWith('[INIT] Short ID')).map(([, meta]) => (meta as { prefix?: string })?.prefix);
    // The counter stays missing, whatever the number of attempts
    const reserve = vi.spyOn(redis, 'redisSequenceReserve').mockResolvedValue(null);
    await initShortIdBackfill(testContext);
    expect(reserve).toHaveBeenCalledTimes(3);
    expect(warnedPrefixes()).toEqual([PREFIX]);
    expect(await redisGetShortIdBackfill(PREFIX)).toBeNull();
    reserve.mockRestore();
    warn.mockClear();
    // Another type fails first: this one is still reserved
    vi.spyOn(redis, 'redisGetShortIdBackfill').mockRejectedValueOnce(new Error('redis is down'));
    await initShortIdBackfill(testContext);
    expect(warnedPrefixes()).toHaveLength(1);
    expect(warnedPrefixes()).not.toContain(PREFIX);
    expect((await redisGetShortIdBackfill(PREFIX))?.blocks).toHaveLength(1);
    expect((await runBackfill())[PREFIX].numbered).toBe(1);
  });

  it('should end the pass of a type when a batch numbers nothing', async () => {
    const rft = await createRft('Backfill no progress');
    await forgetShortIds([rft.id]);
    const warn = vi.spyOn(logApp, 'warn');
    vi.spyOn(engine, 'elBulk').mockResolvedValueOnce({ items: [] } as any);
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 0, batches: 1, stopped: true });
    expect(warn.mock.calls.filter(([message]) => message.includes('numbered no entity'))).toHaveLength(1);
    // The next pass tries again
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 1, batches: 1, stopped: false });
  });

  it('should reserve again above every stored short ID when the counter is lost at the start', async () => {
    const straggler = await createRft('Backfill counter lost');
    const latest = await createRft('Backfill counter lost latest');
    const { sequence: highest } = await loadShortId(latest.id);
    await forgetShortIds([straggler.id]);
    const reserve = loseCounterOnce();
    await initShortIdBackfill(testContext);
    expect(reserve).toHaveBeenCalledTimes(2);
    expect((await redisGetShortIdBackfill(PREFIX))?.blocks).toEqual([{ first: highest + 1, last: highest + 1 }]);
    await runBackfill();
    expect((await loadShortId(straggler.id)).sequence).toBe(highest + 1);
  });

  it('should reserve again above the values still held when the counter is lost during a pass', async () => {
    const first = await createRft('Backfill counter lost held');
    const second = await createRft('Backfill counter lost not held');
    await forgetShortIds([first.id]);
    await initShortIdBackfill(testContext);
    const [held] = (await redisGetShortIdBackfill(PREFIX))!.blocks;
    // No stored short ID is as high as the value held, and the counter is lost before the missing one is reserved
    await forgetShortIds([second.id]);
    const reserve = loseCounterOnce();
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 2, batches: 1, stopped: false });
    expect(reserve).toHaveBeenCalledTimes(2);
    expect((await loadShortId(first.id)).sequence).toBe(held.first);
    expect((await loadShortId(second.id)).sequence).toBe(held.last + 1);
  });

  it('RFC-OCTI-0025/TST-051 should refuse a reservation above the integer limit of the counter', async () => {
    const elements = [await createRft('Backfill limit 1'), await createRft('Backfill limit 2')];
    const sequences = async () => (await Promise.all(elements.map((element) => loadShortId(element.id)))).map(({ sequence }) => sequence);
    await forgetShortIds(elements.map((element) => element.id));
    const key = `sequence:${PREFIX}`;
    const counter = await getClientBase().get(key);
    const warn = vi.spyOn(logApp, 'warn');
    // Room for one value, two are needed
    await getClientBase().set(key, SEQUENCE_MAX - 1);
    try {
      // The platform starts, without any value reserved for this type
      await initShortIdBackfill(testContext);
      const warnings = warn.mock.calls.filter(([message]) => message.startsWith('[INIT] Short ID')).map(([, meta]) => meta as { prefix: string; cause: Error });
      expect(warnings.map(({ prefix }) => prefix)).toEqual([PREFIX]);
      expect(warnings[0].cause.message).toContain('sequence overflow');
      expect(await redisGetShortIdBackfill(PREFIX)).toBeNull();
      // The backfill fails: no entity numbered, and a counter neither raised nor wrapped
      await expect(runBackfill()).rejects.toThrow('sequence overflow');
      expect(await sequences()).toEqual([undefined, undefined]);
      expect(await redisGetShortIdBackfill(PREFIX)).toBeNull();
      expect(Number(await getClientBase().get(key))).toBe(SEQUENCE_MAX - 1);
    } finally {
      await getClientBase().set(key, counter!);
    }
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 2, batches: 1, stopped: false });
    expect(await sequences()).toEqual([Number(counter) + 1, Number(counter) + 2]);
  });
});
