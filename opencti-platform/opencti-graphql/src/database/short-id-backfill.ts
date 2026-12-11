import { logApp } from '../config/conf';
import { DatabaseError } from '../config/errors';
import { BULK_TIMEOUT, elBulk, elRawSearch, ES_RETRY_ON_CONFLICT } from './engine';
import { READ_INDEX_DELETED_OBJECTS, READ_INDEX_STIX_DOMAIN_OBJECTS } from './utils';
import {
  redisDeleteShortIdBackfill,
  redisGetShortIdBackfill,
  redisSequenceRaiseTo,
  redisSequenceReserve,
  redisSetShortIdBackfill,
  SEQUENCE_RESERVE_MAX,
  type ShortIdBackfillState,
} from './redis';
import { elMaxShortIdSequences, SHORT_ID_PREFIXES } from './short-id';
import { xOpenctiShortId, xOpenctiShortIdSequence } from '../schema/attribute-definition';
import { SYSTEM_USER } from '../utils/access';
import { doYield } from '../utils/eventloop-utils';
import type { AuthContext } from '../types/user';

// Backfill of the short IDs of the entities created before the feature (or by a node without it).
// At the start of the platform, under the platform lock, a block of values is reserved for all the existing
// entities of each numbered type, before any node creates one: new entities are numbered after the existing ones.
// The short ID backfill manager then gives these values, oldest created entity first, live and in the trash
// (a restored entity keeps its short ID). Drafts are not numbered: they live in their own index.
// The values not given yet stay in Redis (short_id_backfill:<prefix>), so a run stopped anywhere goes on with the
// next one. A value is removed from the state before it is written: a crash leaves a gap, never a duplicate.
// No stream event is sent and updated_at is not changed: the short ID is a reference, not a change of the knowledge.

type Block = ShortIdBackfillState['blocks'][number];

const BACKFILL_INDICES = [READ_INDEX_STIX_DOMAIN_OBJECTS, READ_INDEX_DELETED_OBJECTS];
const PROGRESS_LOG_INTERVAL = 30000; // ms

// Painless: only an entity without short ID gets one (a value given twice would be a duplicate)
const SET_SHORT_ID_IF_EMPTY_SCRIPT = `
  if (ctx._source.${xOpenctiShortIdSequence.name} == null) {
    ctx._source.${xOpenctiShortId.name} = params.short_id;
    ctx._source.${xOpenctiShortIdSequence.name} = params.sequence;
  } else {
    ctx.op = 'noop';
  }`;

const unnumberedQuery = (type: string) => ({
  bool: {
    filter: [{ term: { 'entity_type.keyword': type } }],
    must_not: [{ exists: { field: xOpenctiShortIdSequence.name } }],
  },
});

const countUnnumbered = async (context: AuthContext, type: string): Promise<number> => {
  const query = { index: BACKFILL_INDICES, body: { size: 0, track_total_hits: true, query: unnumberedQuery(type) } };
  const result = await elRawSearch(context, SYSTEM_USER, type, query);
  return result.hits.total.value;
};

// The oldest created entities without short ID. The internal_id breaks the ties, so the order is stable.
const searchUnnumbered = async (context: AuthContext, type: string, size: number): Promise<{ _index: string; _id: string }[]> => {
  const query = {
    index: BACKFILL_INDICES,
    body: {
      size,
      _source: false,
      query: unnumberedQuery(type),
      sort: [{ created_at: { order: 'asc' } }, { 'internal_id.keyword': { order: 'asc' } }],
    },
  };
  const result = await elRawSearch(context, SYSTEM_USER, type, query);
  return result.hits.hits;
};

const blocksSize = (blocks: Block[]) => blocks.reduce((total, block) => total + block.last - block.first + 1, 0);

// Reserve count values in blocks of at most SEQUENCE_RESERVE_MAX. The counter is first raised to the highest
// sequence stored, so a block is always above every short ID already given (counter lost or behind the data).
const reserveBlocks = async (context: AuthContext, type: string, count: number): Promise<Block[]> => {
  const prefix = SHORT_ID_PREFIXES[type];
  const highest = await elMaxShortIdSequences(context, [type]);
  await redisSequenceRaiseTo(prefix, highest[type]);
  const blocks: Block[] = [];
  let remaining = count;
  while (remaining > 0) {
    const size = Math.min(remaining, SEQUENCE_RESERVE_MAX);
    // The counter exists: it was just raised. Only a Redis flush in between can remove it.
    const block = await redisSequenceReserve(prefix, size);
    if (block === null) {
      throw DatabaseError('Short ID counter is missing', { prefix });
    }
    blocks.push(block);
    remaining -= size;
  }
  return blocks;
};

// Take count values from the front of the blocks: returns the values and the blocks left.
const takeValues = (blocks: Block[], count: number) => {
  const values: number[] = [];
  const left = blocks.map((block) => ({ ...block }));
  while (values.length < count && left.length > 0) {
    const block = left[0];
    values.push(block.first);
    block.first += 1;
    if (block.first > block.last) {
      left.shift();
    }
  }
  return { values, left };
};

// A state is stale when a stored entity already has one of its values: Redis was restored from a backup taken
// before these values were given. Its values cannot be given again.
const isStaleState = async (context: AuthContext, type: string, blocks: Block[]) => {
  const query = {
    index: BACKFILL_INDICES,
    body: {
      size: 0,
      track_total_hits: 1,
      query: {
        bool: {
          filter: [{ term: { 'entity_type.keyword': type } }],
          should: blocks.map((block) => ({ range: { [xOpenctiShortIdSequence.name]: { gte: block.first, lte: block.last } } })),
          minimum_should_match: 1,
        },
      },
    },
  };
  const result = await elRawSearch(context, SYSTEM_USER, type, query);
  return result.hits.total.value > 0;
};

/**
 * At the start of the platform, under the platform lock and after the counters are checked: reserve the values
 * of the entities of each numbered type that have no short ID, unless a backfill is already in progress.
 */
// Not required to start: when it fails, the manager reserves the values later, after the entities created meanwhile
export const initShortIdBackfill = async (context: AuthContext) => {
  const types = Object.keys(SHORT_ID_PREFIXES);
  const reserved: Record<string, number> = {};
  try {
    for (let i = 0; i < types.length; i += 1) {
      const type = types[i];
      const prefix = SHORT_ID_PREFIXES[type];
      const state = await redisGetShortIdBackfill(prefix);
      if (state === null) {
        const count = await countUnnumbered(context, type);
        if (count > 0) {
          const blocks = await reserveBlocks(context, type, count);
          // Not written when another node wrote one first: the values reserved here stay unused (a gap)
          await redisSetShortIdBackfill(prefix, { blocks }, { onlyIfAbsent: true });
          reserved[prefix] = count;
        }
      }
    }
  } catch (err) {
    logApp.warn('[INIT] Short ID values could not be reserved for the existing entities, the backfill manager reserves them later', { cause: err, reserved });
    return;
  }
  if (Object.keys(reserved).length > 0) {
    logApp.info('[INIT] Short ID values reserved for the existing entities', { reserved });
  }
};

export interface ShortIdBackfillResult {
  numbered: number;
  batches: number;
  stopped: boolean;
}

const backfillType = async (context: AuthContext, type: string, batchSize: number, signal?: AbortSignal): Promise<ShortIdBackfillResult> => {
  const prefix = SHORT_ID_PREFIXES[type];
  const result: ShortIdBackfillResult = { numbered: 0, batches: 0, stopped: false };
  const total = await countUnnumbered(context, type);
  let state = await redisGetShortIdBackfill(prefix);
  if (total === 0 && state === null) {
    return result;
  }
  if (state !== null && state.blocks.length > 0 && await isStaleState(context, type, state.blocks)) {
    logApp.warn('[OPENCTI-MODULE] Short ID backfill state is stale, its values are dropped', { prefix, blocks: state.blocks });
    state = null;
  }
  let blocks = state?.blocks ?? [];
  if (blocks.length > 0) {
    // The counter must stay above the values reserved (counter lost or restored since the reservation)
    await redisSequenceRaiseTo(prefix, blocks[blocks.length - 1].last);
  }
  const start = Date.now();
  let lastLog = start;
  let hits = total > 0 ? await searchUnnumbered(context, type, batchSize) : [];
  while (hits.length > 0) {
    signal?.throwIfAborted();
    if (blocksSize(blocks) < hits.length) {
      // More entities than reserved: created without short ID since the reservation (node without the feature)
      const missing = Math.max(hits.length, await countUnnumbered(context, type)) - blocksSize(blocks);
      blocks = [...blocks, ...await reserveBlocks(context, type, missing)];
    }
    const { values, left } = takeValues(blocks, hits.length);
    // Write ahead: the values leave the state before they are written
    await redisSetShortIdBackfill(prefix, { blocks: left });
    blocks = left;
    const body = hits.flatMap((hit, index) => [
      { update: { _index: hit._index, _id: hit._id, retry_on_conflict: ES_RETRY_ON_CONFLICT } },
      { script: { source: SET_SHORT_ID_IF_EMPTY_SCRIPT, params: { short_id: `${prefix}-${values[index]}`, sequence: values[index] } } },
    ]);
    const bulk = await elBulk(context, { refresh: true, timeout: BULK_TIMEOUT, body });
    const updated = (bulk.items ?? []).filter((item: any) => item?.update?.result === 'updated').length;
    result.numbered += updated;
    result.batches += 1;
    if (updated === 0) {
      // Nothing written: the same entities would come back forever
      logApp.warn('[OPENCTI-MODULE] Short ID backfill batch numbered no entity, backfill stopped for this run', { prefix, batch: hits.length });
      result.stopped = true;
      return result;
    }
    if (Date.now() - lastLog >= PROGRESS_LOG_INTERVAL) {
      lastLog = Date.now();
      logApp.info('[OPENCTI-MODULE] Short ID backfill in progress', { prefix, numbered: result.numbered, total, batches: result.batches });
    }
    await doYield();
    hits = await searchUnnumbered(context, type, batchSize);
  }
  // Every entity is numbered: the values left (entities deleted since the reservation) are gaps
  await redisDeleteShortIdBackfill(prefix);
  if (result.numbered > 0) {
    logApp.info('[OPENCTI-MODULE] Short ID backfill done', { prefix, numbered: result.numbered, batches: result.batches, duration_ms: Date.now() - start, unused: blocksSize(blocks) });
  }
  return result;
};

/**
 * Give a short ID to every entity of the numbered types that has none, oldest created first.
 * @returns the result of each prefix that had entities to number
 */
export const backfillShortIds = async (context: AuthContext, opts: { batchSize: number; signal?: AbortSignal }) => {
  const results: Record<string, ShortIdBackfillResult> = {};
  const types = Object.keys(SHORT_ID_PREFIXES);
  for (let i = 0; i < types.length; i += 1) {
    opts.signal?.throwIfAborted();
    const result = await backfillType(context, types[i], opts.batchSize, opts.signal);
    if (result.batches > 0) {
      results[SHORT_ID_PREFIXES[types[i]]] = result;
    }
  }
  return results;
};
