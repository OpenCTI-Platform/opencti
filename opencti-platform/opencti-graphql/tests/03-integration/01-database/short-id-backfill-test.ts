import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { stixDomainObjectDelete } from '../../../src/domain/stixDomainObject';
import { addCaseRft } from '../../../src/modules/case/case-rft/case-rft-domain';
import { ENTITY_TYPE_CONTAINER_CASE_RFT } from '../../../src/modules/case/case-rft/case-rft-types';
import { addDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { ENTITY_TYPE_DRAFT_WORKSPACE } from '../../../src/modules/draftWorkspace/draftWorkspace-types';
import { deleteElementById } from '../../../src/database/middleware';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { elFindByIds, elRawUpdateByQuery } from '../../../src/database/engine';
import { READ_INDEX_DELETED_OBJECTS, READ_INDEX_STIX_DOMAIN_OBJECTS } from '../../../src/database/utils';
import { getClientBase, redisDeleteShortIdBackfill, redisGetShortIdBackfill, redisSetShortIdBackfill } from '../../../src/database/redis';
import { backfillShortIds, initShortIdBackfill } from '../../../src/database/short-id-backfill';
import type { AuthContext } from '../../../src/types/user';
import type { BasicStoreEntity } from '../../../src/types/store';

// The entities created before the feature get their short ID from the backfill: values reserved at the start of the
// platform, given oldest created first by the short ID backfill manager. Tested on Case-Rft (RFT).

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

const runBackfill = () => backfillShortIds(testContext, { batchSize: BATCH_SIZE });

describe('RFC-OCTI-0011/TST-012 Short ID backfill', () => {
  beforeAll(async () => {
    // Every Case-Rft of earlier tests is numbered at creation: only the ones of this file are backfilled
    await runBackfill();
    await redisDeleteShortIdBackfill(PREFIX);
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
    expect((await runBackfill())[PREFIX]).toEqual({ numbered: 1, batches: 1, stopped: false });
    expect((await loadShortId(straggler.id)).sequence).toBeGreaterThan(highest);
  });
});
