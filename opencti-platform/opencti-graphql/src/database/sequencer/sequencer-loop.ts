// POC ingestion sequencer (plan 0009, Stages B3/B5, C1/C2/C6, D1-D6). Two modes:
//   - passthrough (Stage B): one intent at a time through the unchanged path, concurrency 1.
//     Measures the sequential floor; no cache, no batching.
//   - batch (Stages C/D): self-clocking group commit. Per cycle:
//       assemble (residual deferred + unparked + drained queue, round-robin per source)
//       -> pre-resolve the whole batch (C2: at most 2 searches + 1 with-refs load)
//       -> plan (D1 phases, D2 dependency edges and parking, D3 coalescing, P2 chains)
//       -> ONE batch lock over the predicted key set (D4; nested lock sites no-op on held
//          keys through args.sequencer, real-lock only the unpredicted rest)
//       -> apply leaders one at a time (C6), absorbed intents share the leader's result,
//          own writes registered in the map for same-batch consumers (read-your-writes)
//       -> commit: evict own-written ids (D4a), unlock, re-park survivors.
// Parked intents rejoin every later batch until their reference resolves or their deadline
// passes (then they apply through the unchanged path, which behaves exactly as today).
// Errors are caught per intent and rejected on its promise: the GraphQL error contract is
// unchanged. Fail-open watchdog: a dead loop sends every later submit direct and logs.
import conf, { logApp } from '../../config/conf';
import { MissingReferenceFinalError } from '../../config/errors';
import { executionContext, SYSTEM_USER } from '../../utils/access';
import { generateStandardId, getInputIds, getInstanceIds } from '../../schema/identifier';
import { idLabel } from '../../schema/schema-labels';
import { schemaRelationsRefDefinition } from '../../schema/schema-relationsRef';
import { INPUT_EXTERNAL_REFS, INPUT_KILLCHAIN, INPUT_LABELS } from '../../schema/general';
import { ENTITY_TYPE_EXTERNAL_REFERENCE, ENTITY_TYPE_KILL_CHAIN_PHASE, ENTITY_TYPE_LABEL } from '../../schema/stixMetaObject';
import { elCreateIndexWithMapping, elFindByIds, elFlushSequencerWrites, elIndexExists, elPutIndexMappingProperties, elRawBulk, elRawMget, elRawSearch } from '../engine';
import {
  creatableNestedIds,
  DEDUP_STAMP_TTL_S,
  dedupFoundRelationIds,
  dedupStampsOutlived,
  ignoreIndexAlreadyExists,
  isDedupStampedRelation,
  isLockError,
  lockErrorKeys,
  relationDedupLockKey,
  splitPlanOnHeldKeys,
  staleDedupSearches,
} from './sequencer-multi-writer';
import { buildPendingRecords, fireReconcile, initPendingRefs, matchCreatedElement, persistPendingRecords, registerPendingRefsEsOps } from './sequencer-pending-refs';
import type { StrippedRef, StrippedRefInput } from './sequencer-pending-refs';
import { computeApplyLevels, groupIndicesByLevel, producerOutcome, refusalReason, runBounded } from './sequencer-apply-levels';
import { deferIntents, fireResubmit, initPendingIntents, matchLandedIntents, pendingIntentsAccepting, registerPendingIntentsEsOps } from './sequencer-pending-intents';
import { DeferredMissingReferenceError, SEQUENCER_REF_CHANGE_IN_BATCH_ERROR } from '../../config/errors';
import { flushSequencerEvents } from '../stream/stream-handler';
import { lockResources } from '../../lock/master-lock';
import { bumpLockStamps, lockedResources, readLockStamps } from '../redis';
import { getCurrentWriteBuffer, SequencerWriteBuffer, setCurrentWriteBuffer, wroteSince } from './sequencer-write-buffer';
import { SEQUENCER_CONFIG } from './sequencer-config';
import { clearClaims, releaseClaims } from './sequencer-apply-claims';
import { DeferredLanes } from './sequencer-lanes';
import { ParkBook } from './sequencer-park-book';
import { sequencerMetrics } from './sequencer-metrics';
import type { BatchPhase } from './sequencer-metrics';
import { SequencerQueue } from './sequencer-queue';
import { buildIntent, intentOwnIds } from './sequencer-intent';
import { sequencerIdentityMap, startIdentityMapInvalidation } from './sequencer-identity-map';
import { buildBatchPlan, canonicalKey, classifyPhase } from './sequencer-batch-plan';
import { computeBatchLockKeys, computeOwnLockKeys, getCurrentBatchLock, setCurrentBatchLock } from './sequencer-batch-lock';
import { mergedSourceKeys, newEndpointShares, preShareEndpoints, releaseEndpointShares, startEndpointShareRenewal } from './sequencer-endpoint-shares';
import {
  capWeight,
  drainQueue,
  fillWeighted,
  isLikelyNoop,
  isNoopOfServedBasis,
  noopMemoKey,
  NOOP_TOKEN_SOURCE_EXCLUDES,
  NoopMemo,
  NoopMemoDiag,
  noopRecordOf,
  noopTokenOf,
  settleNoopRecords,
  takeNoopMemoHits,
  weightedQueueDepth,
} from './sequencer-noop-memo';
import { markSettledNoop } from './sequencer-unchanged';
import { createNoopFastLane, type NoopFastLane } from './sequencer-noop-fast-lane';
import type { BatchCut, NoopDiagOutcome, NoopMemoHit, NoopMemoMisses, NoopRecord, NoopTarget, NoopToken, NoopVersionsOf } from './sequencer-noop-memo';
import type { CoalesceGroup } from './sequencer-batch-plan';
import type { IntentKind, SequencerIntent } from './sequencer-intent';
import type { AuthContext, AuthUser } from '../../types/user';

const queue = new SequencerQueue();
let loopStarted = false;
let loopDead = false;
// Resolved once the loop can take intents: its stores are initialised (batch mode) or it runs
// (pass-through), or it died (fail open). The chunk intake manager awaits it before consuming
// (startup race 2026-09-24: a retention written while initPendingIntents was still creating
// its index auto-created a mis-mapped index, the init threw and the loop died).
let loopReadyResolve: () => void = () => {};
const loopReady = new Promise<void>((resolve) => {
  loopReadyResolve = resolve;
});
let deferSamples = 0; // P2 diagnosis: bounded defer-refusal sampling
let strippedSamples = 0; // s9.10.2: bounded dead-soft-strip sampling
let missingInBatchSamples = 0; // written-index probe: bounded sampling of refs produced in the batch
let stripSamples = 0; // strip probe (2026-09-24): bounded sampling of soft refs stripped at apply
let lockMissSamples = 0; // fix 2026-09-22: bounded sampling of lock keys outside the batch lock
let failedFallthroughSamples = 0; // probe 2026-09-24: bounded sampling of missing refs failed without retention

// fix 2026-09-22 instrumentation: a key an apply-time lock site asked for and the batch lock did
// not hold; counted by kind (the STIX-like prefix before "--", or "internal" for a bare id)
const recordLockMiss = (keys: string[]) => {
  keys.forEach((key) => {
    const sep = key.indexOf('--');
    const kind = sep > 0 && sep < 40 ? key.slice(0, sep) : 'internal';
    sequencerMetrics.lockEscape(kind);
  });
  if (lockMissSamples < 20) {
    lockMissSamples += 1;
    logApp.info('[SEQUENCER] lock keys outside the batch lock', { keys: keys.slice(0, 5), count: keys.length });
  }
};
// task 0040 multi-platform diagnosis. The batch lock with its own retry delay, the attempt count
// scaled to the same total wait budget. Under contention_diag a first try that finds keys held
// records which ones (one EXISTS round trip) before waiting as usual.
const LOCK_RETRY_DELAY_MS = Number(conf.get('app:concurrency:retry_delay'));
const LOCK_RETRY_COUNT = Number(conf.get('app:concurrency:retry_count'));
const batchLockArgs = (): Record<string, number> => {
  const delay = SEQUENCER_CONFIG.batchLockRetryDelayMs;
  if (delay <= 0 || delay === LOCK_RETRY_DELAY_MS) return {};
  return { retryDelay: delay, retryCount: Math.ceil((LOCK_RETRY_COUNT * LOCK_RETRY_DELAY_MS) / delay) };
};
const keyKind = (key: string): { kind: string; name?: string } => {
  const element = sequencerIdentityMap.peekBare(key);
  if (element) return { kind: element.entity_type, name: element.name ?? element.value ?? element.definition };
  const sep = key.indexOf('--');
  return { kind: sep > 0 && sep < 40 ? key.slice(0, sep) : 'internal' };
};
let contentionSamples = 0;
const acquireBatchLock = async (keys: string[]) => {
  const args = batchLockArgs();
  if (!SEQUENCER_CONFIG.contentionDiag) return lockResources(keys, args);
  try {
    return await lockResources(keys, { ...args, retryCount: 0 });
  } catch (err) {
    if (!isLockError(err)) throw err;
    if (contentionSamples < 5000) {
      contentionSamples += 1;
      const held = await lockedResources(keys).catch(() => [] as string[]);
      logApp.info('[SEQUENCER] batch lock contended', {
        keys: keys.length,
        held: held.length,
        sample: held.slice(0, 20).map((key) => ({ key, ...keyKind(key) })),
      });
    }
    return lockResources(keys, args);
  }
};

// s9.9: batches a group may be skipped for a failed in-batch producer before it applies
// through today's path anyway
const FAILED_PRODUCER_DEFER_LIMIT = 2;
const isRefChangeInBatch = (err: unknown) => (err as any)?.extensions?.code === SEQUENCER_REF_CHANGE_IN_BATCH_ERROR;
// task 0040 partial acquire: batches a group may be carried for a held key before its batch waits
// for the whole lock again
const PARTIAL_CARRY_LIMIT = 3;

// task 0040 no-op memo (sequencer-noop-memo.ts): the recorded no-ops, the keys of the intents of
// the running batch, and the entity types an apply already ended as a no-op
const noopMemo = new NoopMemo(SEQUENCER_CONFIG.noopMemoSize);
const noopMemoKeys = new WeakMap<SequencerIntent, string>();
const noopMemoTypes = new Set<string>();
// batch-local: the tokens of the upsert targets read just before their basis, by internal id,
// the no-ops seen at apply, recorded at commit (settleNoopRecords), and the ids of their targets,
// evicted at commit like the written ones (outside writtenIds: settleNoopRecords drops a written
// target)
const basisVersions = new Map<string, NoopToken>();
const noopRecords: NoopRecord[] = [];
const noopTargetIds: string[] = [];
// contention_diag: per type outcomes of the memo, logged every NOOP_DIAG_EVERY batches
const noopDiag = new NoopMemoDiag();
const NOOP_DIAG_EVERY = 100;
let noopDiagBatches = 0;
const noopDiagOn = () => SEQUENCER_CONFIG.noopMemo && SEQUENCER_CONFIG.contentionDiag;

const noopVersionsOf: NoopVersionsOf = async (targets: NoopTarget[]) => {
  const tokens = new Map<string, NoopToken>();
  if (targets.length === 0) return tokens;
  const data = await elRawMget({ docs: targets.map(({ id, index }) => ({ _index: index, _id: id })), _source_excludes: NOOP_TOKEN_SOURCE_EXCLUDES });
  sequencerMetrics.esOp('mget');
  (data?.docs ?? []).forEach((doc: any) => {
    if (doc.found && typeof doc._seq_no === 'number') tokens.set(doc._id, noopTokenOf(doc._seq_no, doc._primary_term, doc._source));
  });
  return tokens;
};

// A leader whose upsert changed nothing against the served basis: recorded at commit when nothing
// else happened during its apply (no strip, no plan-time dead strip). Both the intent type and the
// stored type key the memo (the hit check reads the first, the version read the second).
const recordNoop = (group: CoalesceGroup, result: any, basis: any, stripSink: StrippedRef[]) => {
  const { leader, absorbed } = group;
  if (stripSink.length > 0 || [leader, ...absorbed].some((intent) => (intent.deadStrippedRefs ?? []).length > 0)) {
    sequencerMetrics.mapEvent('noop_memo_stripped');
    return;
  }
  const key = noopMemoKeys.get(leader);
  if (!key) {
    if (leader.kind === 'entity' && !noopMemoTypes.has(leader.type)) {
      noopMemoTypes.add(leader.type);
      noopMemoTypes.add(basis.entity_type);
      sequencerMetrics.mapEvent('noop_memo_first_of_type');
    } else {
      sequencerMetrics.mapEvent('noop_memo_unkeyed'); // ineligible, or batched before its type was keyed
    }
    return;
  }
  const record = noopRecordOf(key, leader, basis, result, basisVersions.get(basis.internal_id));
  if (record) noopRecords.push(record);
  else sequencerMetrics.mapEvent('noop_memo_no_version');
};

// commit of a batch, its lock still held
const commitNoopRecords = async (writtenIds: string[]) => {
  if (noopRecords.length === 0) return;
  try {
    const { kept, dropped, hashMatches } = await settleNoopRecords(noopRecords, writtenIds, noopVersionsOf);
    if (hashMatches > 0) sequencerMetrics.mapEvent('noop_memo_hash_match', hashMatches);
    kept.forEach((record) => noopMemo.record(record));
    if (noopDiagOn()) {
      const keptSet = new Set(kept);
      const written = new Set(writtenIds);
      noopRecords.forEach((record) => {
        const type = record.result?.entity_type ?? 'unknown';
        if (keptSet.has(record)) noopDiag.count(type, 'recorded', record.key);
        else noopDiag.count(type, record.targetIds.some((id) => written.has(id)) ? 'dropped_written' : 'dropped_version', record.key);
      });
    }
    if (kept.length > 0) sequencerMetrics.mapEvent('noop_memo_recorded', kept.length);
    if (dropped > 0) sequencerMetrics.mapEvent('noop_memo_record_dropped', dropped);
  } catch (err) {
    logApp.warn('[SEQUENCER] no-op memo versions unreadable at commit, nothing recorded', { cause: err });
  }
};

export const isSequencerLoopAlive = () => loopStarted && !loopDead;

// stall probe (2026-09-25): where an intent stands from the loop's point of view, for the chunk
// manager's watchdog (apply_concurrency 16 left two chunk operations unsettled with no lock held)
type LoopSnapshot = {
  batchIds: Set<string>;
  parkedIds: Set<string>;
  carriedIds: Set<string>;
  parked: number;
  batch: number;
  lanes: number;
  hasLaneResident: (id: string) => boolean;
};
let loopSnapshot: (() => LoopSnapshot) | null = null;
// the loop's deferred lanes woken by intents settled outside a cycle (the no-op fast lane)
let wakeLanesLanded: ((ids: string[]) => void) | null = null;

const recordNoopMemoMisses = (misses: NoopMemoMisses) => {
  if (misses.ineligible > 0) sequencerMetrics.mapEvent('noop_memo_ineligible', misses.ineligible);
  if (misses.noEntry > 0) sequencerMetrics.mapEvent('noop_memo_no_entry', misses.noEntry);
  if (misses.datesChanged > 0) sequencerMetrics.mapEvent('noop_memo_dates_changed', misses.datesChanged);
  if (misses.idsChanged > 0) sequencerMetrics.mapEvent('noop_memo_ids_changed', misses.idsChanged);
  if (misses.tokenChanged > 0) sequencerMetrics.mapEvent('noop_memo_token_changed', misses.tokenChanged);
  if (misses.inBatchWriter > 0) sequencerMetrics.mapEvent('noop_memo_inbatch_writer', misses.inBatchWriter);
  if (misses.hashMatches > 0) sequencerMetrics.mapEvent('noop_memo_hash_match', misses.hashMatches);
};

// The intents a recorded no-op settles: resolved with the recorded result, as at the commit of an applied no-op
const settleNoopHits = (hits: NoopMemoHit[]) => {
  hits.forEach(({ intent, result }) => {
    sequencerMetrics.intent('noop_memo', intent.kind);
    markSettledNoop(result);
    intent.resolve(result);
    const reconciled = matchCreatedElement(result);
    if (reconciled.length > 0) fireReconcile(reconciled);
    const landed = matchLandedIntents(result);
    if (landed.length > 0) fireResubmit(landed);
  });
};

// task 0050 no-op fast lane (sequencer-noop-fast-lane.ts): pending = queued, or where the loop holds intents
let noopFastLane: NoopFastLane | null = null;
const fastLane = (): NoopFastLane => {
  if (!noopFastLane) {
    noopFastLane = createNoopFastLane({
      targetIdsOf: (intent) => {
        const key = noopMemoKeys.get(intent) ?? noopMemoKey(intent);
        return key === null ? null : (noopMemo.peek(key)?.targetIds ?? null);
      },
      ownIdsOf: intentOwnIds,
      pendingSnapshot: () => {
        const snapshot = loopSnapshot?.();
        return (id) => queue.hasCandidate(id) || (!!snapshot && (snapshot.batchIds.has(id) || snapshot.parkedIds.has(id)
          || snapshot.carriedIds.has(id) || snapshot.hasLaneResident(id)));
      },
      check: async (intents) => {
        const tCheck = Date.now();
        const mCheck = sequencerMetrics.mark();
        try {
          const { hits, rest, misses } = await takeNoopMemoHits(intents, noopMemo, noopVersionsOf, noopMemoKeys, noopMemoTypes);
          recordNoopMemoMisses(misses);
          return { hits, rest };
        } catch (err) {
          logApp.warn('[SEQUENCER] no-op memo versions unreadable, the likely no-ops are queued', { cause: err });
          return { hits: [], rest: intents };
        } finally {
          sequencerMetrics.phase('noop_fast_lane', (Date.now() - tCheck) / 1000, mCheck);
        }
      },
      settle: (hits) => {
        settleNoopHits(hits);
        wakeLanesLanded?.(hits.flatMap(({ intent }) => intentOwnIds(intent)));
      },
      onGroup: ({ hits, blocked, missed }) => {
        sequencerMetrics.mapEvent('noop_fast_hit', hits);
        sequencerMetrics.mapEvent('noop_fast_blocked', blocked);
        sequencerMetrics.mapEvent('noop_fast_miss', missed);
      },
      maxGroup: SEQUENCER_CONFIG.noopFastLaneGroup,
    });
  }
  return noopFastLane;
};

const intentQueuedHook = (context: AuthContext) => {
  // the caller's pre-loop phase ends here (chunk intake pacing, see chunkIntakeManager)
  if (typeof context.onIntentQueued === 'function') {
    try {
      context.onIntentQueued();
    } catch (e) {
      logApp.warn('[SEQUENCER] onIntentQueued hook failed', { cause: e });
    }
  }
};
export type IntentLocation = 'queued' | 'lane' | 'parked' | 'in_batch' | 'carried' | 'unknown';
export const describeIntentLocation = (ids: string[]): IntentLocation => {
  if (ids.some((id) => queue.hasCandidate(id))) return 'queued';
  const snapshot = loopSnapshot?.();
  if (snapshot) {
    if (ids.some((id) => snapshot.hasLaneResident(id))) return 'lane';
    if (ids.some((id) => snapshot.parkedIds.has(id))) return 'parked';
    if (ids.some((id) => snapshot.batchIds.has(id))) return 'in_batch';
    if (ids.some((id) => snapshot.carriedIds.has(id))) return 'carried';
  }
  return 'unknown';
};
// Intents waiting in the queue, and the listeners told when the loop took a batch from it (the
// worker-less intake releases operations against the queue depth, intake/workerless)
// task 0040 no-op tag: under noop_tag_caps the release set point counts a tagged intent at 1 / noop_tag_ceiling_ratio
// (at weight 0 the queue filled to queue_max_intents); a full set point of tagged intents is then ratio x what it
// is untagged, the same ratio as the cycle ceiling
const noopTagCapsOn = () => SEQUENCER_CONFIG.noopMemo && SEQUENCER_CONFIG.noopTagCaps;
const noopTagWeight = (intent: SequencerIntent) => capWeight(intent, noopTagCapsOn());
const noopTagCeiling = () => (noopTagCapsOn() ? SEQUENCER_CONFIG.noopTagCeilingRatio * SEQUENCER_CONFIG.maxBatchSize : Infinity);
const noopTagMaxBytes = () => (noopTagCapsOn() ? SEQUENCER_CONFIG.maxBatchBytes : Infinity);
export const sequencerQueueDepth = () => weightedQueueDepth(queue, noopTagCapsOn(), SEQUENCER_CONFIG.noopTagCeilingRatio);
const queueTakenListeners = new Set<() => void>();
export const onSequencerQueueTaken = (listener: () => void) => {
  queueTakenListeners.add(listener);
  return () => queueTakenListeners.delete(listener);
};
const notifyQueueTaken = () => queueTakenListeners.forEach((listener) => {
  try {
    listener();
  } catch (e) {
    logApp.warn('[SEQUENCER] queue taken listener failed', { cause: e });
  }
});
export const sequencerLoopGauges = () => {
  const snapshot = loopSnapshot?.();
  return { alive: isSequencerLoopAlive(), queue: queue.size(), lanes: snapshot?.lanes ?? 0, parked: snapshot?.parked ?? 0, batch: snapshot?.batch ?? 0 };
};

// storeLoadByIdsWithRefs lives in middleware.ts, which imports this module: the loader is
// registered by middleware at module init instead of imported (no cycle).
type WithRefsLoader = (context: AuthContext, user: AuthUser, ids: string[]) => Promise<any[]>;
type DedupLoader = (context: AuthContext, input: Record<string, any>, inputIds: string[]) => Promise<any[]>;
type DedupManyLoader = (context: AuthContext, jobs: { input: Record<string, any>; inputIds: string[] }[], maxConcurrentSearches: number) => Promise<(any[] | null)[]>;
let withRefsLoader: WithRefsLoader | null = null;
let dedupLoader: DedupLoader | null = null;
let dedupManyLoader: DedupManyLoader | null = null;
export const registerSequencerLoaders = (loaders: {
  storeLoadByIdsWithRefs: WithRefsLoader;
  searchExistingRelations?: DedupLoader;
  searchExistingRelationsMany?: DedupManyLoader;
}) => {
  withRefsLoader = loaders.storeLoadByIdsWithRefs;
  dedupLoader = loaders.searchExistingRelations ?? null;
  dedupManyLoader = loaders.searchExistingRelationsMany ?? null;
};

// s10.3 rung 1: relation-dedup prefetch. At pre-resolve, every relation intent whose
// endpoints are already resolvable runs its dedup query CONCURRENTLY (the same filters as
// getExistingRelations, through the registered loader); a relation whose endpoint is
// known-absent at batch start cannot have a pre-existing duplicate, so it is served [] with
// no query at all. Apply-time getExistingRelations consumes the entry through
// takeSequencerDedupPrefetch and only trusts it if its own input ids are a subset of the
// prefetched ones (rename-at-resolution safety). Cleared at every batch boundary.
const dedupPrefetch = new Map<string, { inputIds: Set<string>; existing: any[] }>();
// dedup key probe (2026-09-25): from|to|type of every prefetched entry, to split an apply-time
// key miss into "an entry exists for these endpoints but the key differs" (dates / creator
// normalisation) and "no entry at all" (the prefetch skipped this relation)
const dedupPrefetchEndpoints = new Set<string>();
const dedupEndpointsOf = (key: string) => key.split('|').slice(0, 3).join('|');
// task 0040 step B2 (dedup_before_lock): the relation-dedup lock key of each search made before the
// batch lock, and the stamps of those keys read before the searches (staleDedupSearches)
const dedupLockKeyOfSearch = new Map<string, string>();
const dedupStampsBefore = new Map<string, string>();
let dedupStampsReadAt = 0;
const setDedupPrefetch = (key: string, entry: { inputIds: Set<string>; existing: any[] }) => {
  dedupPrefetch.set(key, entry);
  dedupPrefetchEndpoints.add(dedupEndpointsOf(key));
};

export const sequencerDedupPrefetchKey = (fromInternalId: string, toInternalId: string, input: Record<string, any>, createdByInternalId?: string | null): string => {
  const dates = ['start_time', 'stop_time', 'first_seen', 'last_seen'].map((k) => String(input[k] ?? '')).join('|');
  // createdBy discriminates the dedup query ONLY when the deduplication config is
  // created_by_based for this relation type (default false). Including it
  // unconditionally broke almost every prefetch consumption: the creator identity is
  // typically created IN the same batch, unresolvable at pre-resolve (raw id in the
  // key) but resolved at apply (internal id in the key). Measured on rung1/rung1.1:
  // 8.8k served of 40k prefetched, unchanged by the id-subset fix (s10.3.2).
  const dedupConfig = conf.get('relations_deduplication') ?? { created_by_based: false, types_overrides: {} };
  const config = dedupConfig.types_overrides?.[input.relationship_type] ?? dedupConfig;
  const createdByPart = config.created_by_based ? (createdByInternalId ?? '') : '';
  return `${fromInternalId}|${toInternalId}|${input.relationship_type}|${dates}|${createdByPart}`;
};

export const takeSequencerDedupPrefetch = (key: string, applyInputIds: string[]): any[] | null => {
  const entry = dedupPrefetch.get(key);
  if (!entry) {
    // s10.3.2 diagnosis: distinguish a key miss from a subset rejection
    if (dedupPrefetch.size > 0) {
      sequencerMetrics.searchCaller('relation_dedup_miss_key');
      sequencerMetrics.searchCaller(dedupPrefetchEndpoints.has(dedupEndpointsOf(key)) ? 'relation_dedup_miss_key_diff' : 'relation_dedup_miss_no_entry');
    }
    return null;
  }
  if (!applyInputIds.every((id) => entry.inputIds.has(id))) {
    sequencerMetrics.searchCaller('relation_dedup_miss_subset');
    return null;
  }
  return entry.existing;
};

// s10.3: nested meta objects (external references, kill chain phases, labels) are
// auto-created INSIDE the parent's apply; their ids are derivable from the raw input, so
// probing them at pre-resolve feeds the map (present -> the nested existence check is
// served positive) or the negative cache (absent -> the guaranteed-negative ES search is
// skipped). Measured before this existed: finder_meta = 86,981 searches/run, the single
// largest channel (plan 0010 step 1).
const deriveNestedMetaIds = (input: Record<string, any>): { type: string; id: string }[] => {
  const out: { type: string; id: string }[] = [];
  const labels = input[INPUT_LABELS];
  if (Array.isArray(labels)) {
    labels.forEach((label: any) => {
      if (typeof label === 'string') out.push({ type: ENTITY_TYPE_LABEL, id: idLabel(label) });
    });
  }
  const derive = (entries: any, type: string) => {
    if (!Array.isArray(entries)) return;
    entries.forEach((entry: any) => {
      try {
        if (typeof entry === 'string') out.push({ type, id: entry });
        else if (entry && typeof entry === 'object') out.push({ type, id: generateStandardId(type, entry) });
      } catch {
        // underspecified nested input: it will fail identically at apply, nothing to probe
      }
    });
  };
  derive(input[INPUT_EXTERNAL_REFS], ENTITY_TYPE_EXTERNAL_REFERENCE);
  derive(input[INPUT_KILLCHAIN], ENTITY_TYPE_KILL_CHAIN_PHASE);
  return out;
};

// C2 pre-resolution: two steps, both as SYSTEM_USER under a sequencer-owned context.
const collectBatchResolveIds = (batch: SequencerIntent[]) => {
  const typedIds = new Map<string, Set<string>>();
  const untypedIds = new Set<string>();
  const entityCandidateIds = new Set<string>();
  const addTyped = (type: string, id: string) => {
    let group = typedIds.get(type);
    if (!group) {
      group = new Set<string>();
      typedIds.set(type, group);
    }
    group.add(id);
  };
  batch.forEach((intent) => {
    if (intent.kind === 'entity') {
      intent.candidateIds.forEach((id) => {
        addTyped(intent.type, id);
        entityCandidateIds.add(id);
      });
    } else {
      intent.candidateIds.forEach((id) => untypedIds.add(id));
    }
    intent.referencedIds.forEach((id) => untypedIds.add(id));
    deriveNestedMetaIds(intent.input).forEach(({ type, id }) => addTyped(type, id));
  });
  return { typedIds, untypedIds, entityCandidateIds };
};

// Rung 5 increment 1 (resolve-ahead): warm the identity map for a set of intents grabbed
// from the queue while the CURRENT batch awaits its commit bulk. WARM-UP ONLY: no absence
// marking and no dedup prefetch (both are per-batch state, wiped by the running batch's
// end-of-batch clears), and any entry made stale by the running batch is removed right
// after by its evict(writtenIds). Reads happen pre-refresh: an entity the running batch
// is creating resolves as a miss here and simply re-resolves next cycle (defer path).
// Bounded search packets (preresolve_ids_per_search): N ids per search, one search at a time,
// so the engine load of a batch's resolution does not grow with the batch cap.
const inPackets = async <T>(ids: string[], run: (packet: string[]) => Promise<T[]>): Promise<T[]> => {
  const size = SEQUENCER_CONFIG.preresolveIdsPerSearch;
  if (size <= 0 || ids.length <= size) return run(ids);
  const results: T[] = [];
  for (let i = 0; i < ids.length; i += size) {
    const packet = await run(ids.slice(i, i + size));
    packet.forEach((item) => results.push(item));
  }
  return results;
};

const warmResolveAhead = async (batch: SequencerIntent[]) => {
  const t0 = Date.now();
  const context = executionContext('sequencer', SYSTEM_USER);
  const { typedIds, untypedIds, entityCandidateIds } = collectBatchResolveIds(batch);
  const typedMisses: string[] = [];
  const typedTypes = new Set<string>();
  typedIds.forEach((ids, type) => {
    ids.forEach((id) => {
      if (!sequencerIdentityMap.hasBare(id)) {
        typedMisses.push(id);
        typedTypes.add(type);
      }
    });
  });
  if (typedMisses.length > 0) {
    const hits = await inPackets(typedMisses, (packet) => elFindByIds(context, SYSTEM_USER, packet, { type: Array.from(typedTypes), searchCaller: 'sequencer_resolve_ahead' }) as Promise<any[]>);
    sequencerIdentityMap.ingestBare(hits);
    sequencerMetrics.esOp('search');
  }
  const untypedMisses = Array.from(untypedIds).filter((id) => !sequencerIdentityMap.hasBare(id));
  if (untypedMisses.length > 0) {
    const hits = await inPackets(untypedMisses, (packet) => elFindByIds(context, SYSTEM_USER, packet, { searchCaller: 'sequencer_resolve_ahead' }) as Promise<any[]>);
    sequencerIdentityMap.ingestBare(hits);
    sequencerMetrics.esOp('search');
  }
  // multi_writer: the diff bases are read under the batch lock, a warm one would be read again
  if (withRefsLoader && !SEQUENCER_CONFIG.multiWriter) {
    const targetIds = new Set<string>();
    entityCandidateIds.forEach((id) => {
      if (sequencerIdentityMap.hasBare(id)) targetIds.add(id);
    });
    if (targetIds.size > 0) {
      const loader = withRefsLoader;
      const loaded = await inPackets(Array.from(targetIds), (packet) => loader(context, SYSTEM_USER, packet));
      loaded.forEach((element) => sequencerIdentityMap.ingestWithRefs(element));
      sequencerMetrics.esOp('search', 3);
    }
  }
  sequencerMetrics.phase('resolve_ahead', (Date.now() - t0) / 1000);
};

// step 2 of the pre-resolution: upsert targets = entity candidate ids now resolved; load their
// diff basis once
const loadUpsertBases = async (context: AuthContext, entityCandidateIds: Set<string>) => {
  if (withRefsLoader) {
    const targetIds = new Set<string>();
    entityCandidateIds.forEach((id) => {
      if (sequencerIdentityMap.hasBare(id)) targetIds.add(id);
    });
    if (targetIds.size > 0) {
      // task 0040 no-op memo: the versions of the targets of a memoized type, read BEFORE their
      // basis, kept once the basis is loaded (a failed read records nothing)
      const memoTargets = new Map<string, NoopTarget>();
      if (SEQUENCER_CONFIG.noopMemo && noopMemoTypes.size > 0) {
        targetIds.forEach((id) => {
          const element = sequencerIdentityMap.peekBare(id);
          if (element && noopMemoTypes.has(element.entity_type) && typeof element._index === 'string') {
            memoTargets.set(element.internal_id, { id: element.internal_id, index: element._index });
          }
        });
      }
      const versions = memoTargets.size > 0 ? await noopVersionsOf(Array.from(memoTargets.values())).catch(() => null) : null;
      const loader = withRefsLoader;
      const loaded = await inPackets(Array.from(targetIds), (packet) => loader(context, SYSTEM_USER, packet));
      loaded.forEach((element) => sequencerIdentityMap.ingestWithRefs(element));
      sequencerMetrics.esOp('search', 3); // element + meta rels + their targets
      versions?.forEach((version, id) => basisVersions.set(id, version));
    }
  }
};

// step 3 of the pre-resolution
const prefetchRelationDedup = async (context: AuthContext, batch: SequencerIntent[]) => {
  // step 3 (s10.3 rung 1): dedup prefetch for the batch's relation intents (see header note)
  if (dedupLoader) {
    const jobs: { key: string; inputIds: string[]; input: Record<string, any>; run: () => Promise<any[]> }[] = [];
    let batchOwnIds: Set<string> | null = null;
    batch.forEach((intent) => {
      if (intent.kind !== 'relation') return;
      const { fromId, toId, createdBy } = intent.input;
      if (typeof fromId !== 'string' || typeof toId !== 'string') return;
      const fromElement = sequencerIdentityMap.peekBare(fromId);
      const toElement = sequencerIdentityMap.peekBare(toId);
      const createdByKey = typeof createdBy === 'string'
        ? (sequencerIdentityMap.resolveInternalId(createdBy) ?? createdBy)
        : (createdBy?.internal_id ?? null);
      const key = sequencerDedupPrefetchKey(
        fromElement?.internal_id ?? fromId,
        toElement?.internal_id ?? toId,
        intent.input,
        createdByKey,
      );
      if (dedupPrefetch.has(key)) return;
      const endpointAbsent = (!fromElement && sequencerIdentityMap.isKnownAbsent(fromId, null))
        || (!toElement && sequencerIdentityMap.isKnownAbsent(toId, null));
      if (endpointAbsent) {
        // an endpoint absent at batch start cannot carry a pre-existing duplicate
        setDedupPrefetch(key, { inputIds: new Set(intent.candidateIds), existing: [] });
        return;
      }
      if (!fromElement || !toElement) {
        // endpoint not resolved yet: live query at apply. Probe (2026-09-25): is the missing
        // endpoint produced by an intent of this very batch (a creation, so no pre-existing
        // relation can reference it), or unknown here?
        const own = batchOwnIds ?? new Set<string>(batch.flatMap((i) => intentOwnIds(i)));
        batchOwnIds = own;
        const missing = [fromElement ? null : fromId, toElement ? null : toId].filter((id): id is string => id !== null);
        sequencerMetrics.searchCaller(missing.every((id) => own.has(id)) ? 'relation_dedup_skip_inbatch' : 'relation_dedup_skip_unresolved');
        return;
      }
      // entity_type is REQUIRED: without it getInputIds throws in generateAliasesId and the
      // catch below silently keeps candidateIds, defeating the whole union (s10.3.3 diagnosis:
      // 50/50 sampled subset rejections were missing ONLY the regenerated relationship
      // standard id). Same trap as the entity intake candidateIds (see middleware.ts).
      const dedupInput = { ...intent.input, entity_type: intent.input.relationship_type, from: fromElement, to: toElement };
      // s10.3.1: the apply-time ids include the POST-RESOLUTION standard id, which the
      // plan-time candidateIds do not carry. With endpoints resolved it is computable
      // here with the SAME function apply uses; without it the subset check rejected
      // almost every prefetch (measured on rung1-a: 8,830 served of 40,409 prefetched).
      let inputIds = intent.candidateIds;
      try {
        inputIds = Array.from(new Set([...intent.candidateIds, ...getInputIds(intent.input.relationship_type, dedupInput, false)]));
      } catch {
        // underspecified input: keep candidateIds; the subset check will fall back live
      }
      if (SEQUENCER_CONFIG.multiWriter) dedupLockKeyOfSearch.set(key, relationDedupLockKey(intent.input.relationship_type, fromElement.internal_id, toElement.internal_id));
      jobs.push({ key, inputIds, input: dedupInput, run: () => (dedupLoader as DedupLoader)(context, dedupInput, inputIds) });
    });
    // msearch form (dedup_prefetch_msearch, 2026-09-25): the batch's dedup queries in packets of
    // dedup_prefetch_msearch_size per engine round trip, dedup_prefetch_concurrency of them run
    // at once by the engine; a query answered null keeps the live query at apply
    const manyLoader = SEQUENCER_CONFIG.dedupPrefetchMsearch ? dedupManyLoader : null;
    for (let i = 0; manyLoader && i < jobs.length; i += SEQUENCER_CONFIG.dedupPrefetchMsearchSize) {
      const slice = jobs.slice(i, i + SEQUENCER_CONFIG.dedupPrefetchMsearchSize);
      // prefetch is an optimization: on failure the live query at apply remains
      const results: (any[] | null)[] = await manyLoader(context, slice.map((job) => ({ input: job.input, inputIds: job.inputIds })), SEQUENCER_CONFIG.dedupPrefetchConcurrency)
        .catch(() => []);
      results.forEach((existing, j) => {
        if (existing) setDedupPrefetch(slice[j].key, { inputIds: new Set(slice[j].inputIds), existing });
      });
    }
    for (let i = 0; !manyLoader && i < jobs.length; i += SEQUENCER_CONFIG.dedupPrefetchConcurrency) {
      const slice = jobs.slice(i, i + SEQUENCER_CONFIG.dedupPrefetchConcurrency);
      const results = await Promise.all(slice.map(async (job) => {
        try {
          return await job.run();
        } catch {
          return null; // prefetch is an optimization: the live query at apply remains
        }
      }));
      results.forEach((existing, j) => {
        if (existing) setDedupPrefetch(slice[j].key, { inputIds: new Set(slice[j].inputIds), existing });
      });
    }
  }
};

const preResolveBatch = async (batch: SequencerIntent[]) => {
  const t0 = Date.now();
  const m0 = sequencerMetrics.mark();
  const context = executionContext('sequencer', SYSTEM_USER);
  // s10.3: the negative cache and the dedup prefetch are strictly per-batch state
  sequencerIdentityMap.clearAbsent();
  dedupPrefetch.clear();
  dedupPrefetchEndpoints.clear();
  dedupLockKeyOfSearch.clear();
  dedupStampsBefore.clear();
  basisVersions.clear();
  noopRecords.length = 0;
  noopTargetIds.length = 0;
  const { typedIds, untypedIds, entityCandidateIds } = collectBatchResolveIds(batch);
  const typedMisses: string[] = [];
  const typedTypes = new Set<string>();
  typedIds.forEach((ids, type) => {
    ids.forEach((id) => {
      if (!sequencerIdentityMap.hasBare(id)) {
        typedMisses.push(id);
        typedTypes.add(type);
      }
    });
  });
  const untypedMisses = Array.from(untypedIds).filter((id) => !sequencerIdentityMap.hasBare(id));
  if (typedMisses.length > 0) {
    const hits = await inPackets(typedMisses, (packet) => elFindByIds(context, SYSTEM_USER, packet, { type: Array.from(typedTypes), searchCaller: 'sequencer_preresolve' }) as Promise<any[]>);
    sequencerIdentityMap.ingestBare(hits);
    sequencerMetrics.esOp('search');
    // s10.3: probed under the type union and not found = known absent for any query whose
    // type filter is a subset of that union (see sequencer-identity-map)
    sequencerIdentityMap.markAbsent(typedMisses.filter((id) => !sequencerIdentityMap.hasBare(id)), Array.from(typedTypes));
  }
  if (untypedMisses.length > 0) {
    const hits = await inPackets(untypedMisses, (packet) => elFindByIds(context, SYSTEM_USER, packet, { searchCaller: 'sequencer_preresolve' }) as Promise<any[]>);
    sequencerIdentityMap.ingestBare(hits);
    sequencerMetrics.esOp('search');
    // probed with no type filter = unconditionally absent
    sequencerIdentityMap.markAbsent(untypedMisses.filter((id) => !sequencerIdentityMap.hasBare(id)), null);
  }
  // task 0040 multi_writer: another platform may write between this resolution and the batch
  // lock, the diff bases and the relation dedup are read under the lock (resolveUnderLock). Step B2
  // (dedup_before_lock): the dedup searches run now, after reading the stamps of their keys; under
  // the lock only the searches whose key was stamped since run again.
  if (!SEQUENCER_CONFIG.multiWriter) {
    await loadUpsertBases(context, entityCandidateIds);
    await prefetchRelationDedup(context, batch);
  } else if (SEQUENCER_CONFIG.dedupBeforeLock) {
    // the searches of the other relation types read no stamp: searched again under the lock
    const keys = new Set<string>();
    batch.forEach((intent) => {
      if (intent.kind !== 'relation' || !isDedupStampedRelation(intent.input.relationship_type)) return;
      const key = relationDedupKey(intent);
      if (key) keys.add(key);
    });
    dedupStampsReadAt = Date.now();
    const stamps = await readLockStamps(Array.from(keys)).catch((err) => {
      logApp.warn('[SEQUENCER] dedup stamps unreadable, the dedup runs under the lock', { cause: err });
      return null;
    });
    if (stamps) {
      stamps.forEach((stamp, key) => dedupStampsBefore.set(key, stamp));
      await prefetchRelationDedup(context, batch);
      sequencerMetrics.mapEvent('dedup_before_lock', dedupPrefetch.size);
    }
  }
  sequencerMetrics.phase('resolve', (Date.now() - t0) / 1000, m0);
};

// task 0040 defect 2: the relations the dedup found under the batch lock get their with-refs basis
// read now, in one go, served by the map to this batch's upserts and evicted at its end
// (sequencer-multi-writer relationBasisContext)
const batchRelationBases = new Set<string>();
const loadRelationUpsertBases = async (context: AuthContext) => {
  const ids = dedupFoundRelationIds(dedupPrefetch.values());
  if (!withRefsLoader || ids.length === 0) return;
  const loader = withRefsLoader;
  const loaded = await inPackets(ids, (packet) => loader(context, SYSTEM_USER, packet));
  loaded.forEach((element) => {
    sequencerIdentityMap.ingestWithRefs(element);
    batchRelationBases.add(element.internal_id);
  });
  sequencerMetrics.esOp('search', 3);
};
const evictRelationUpsertBases = () => {
  if (batchRelationBases.size === 0) return;
  sequencerIdentityMap.evict(Array.from(batchRelationBases), 'write');
  batchRelationBases.clear();
};

// task 0040 multi_writer: the batch lock is held. The ids the resolution found absent are searched
// again: a platform that created one released its lock after its refresh, so the search sees it,
// and the batch must resolve again (returns the elements found). Otherwise the diff bases and the
// relation dedup are read now, under the lock.
const resolveUnderLock = async (batch: SequencerIntent[]): Promise<any[]> => {
  const t0 = Date.now();
  const m0 = sequencerMetrics.mark();
  const context = executionContext('sequencer', SYSTEM_USER);
  // task 0040 step B1: each read of this phase timed apart (locked_* sub-phases, parts of resolve_locked)
  const timed = async <T>(phase: BatchPhase, read: () => Promise<T>): Promise<T> => {
    const ts = Date.now();
    const ms = sequencerMetrics.mark();
    try {
      return await read();
    } finally {
      sequencerMetrics.phase(phase, (Date.now() - ts) / 1000, ms);
    }
  };
  const absent = sequencerIdentityMap.knownAbsentIds();
  if (absent.length > 0) {
    const found = await timed('locked_recheck', () => inPackets(absent, (packet) => elFindByIds(context, SYSTEM_USER, packet, { searchCaller: 'sequencer_recheck' }) as Promise<any[]>));
    sequencerMetrics.esOp('search');
    if (found.length > 0) {
      sequencerMetrics.phase('resolve_locked', (Date.now() - t0) / 1000, m0);
      return found;
    }
  }
  await timed('locked_bases', () => loadUpsertBases(context, collectBatchResolveIds(batch).entityCandidateIds));
  // step B2: the searches made before the lock whose relation-dedup key was stamped since are dropped
  // and run again below with the ones not made yet (stamps unreadable: all of them)
  if (dedupLockKeyOfSearch.size > 0) {
    const stampsNow = await readLockStamps(Array.from(dedupStampsBefore.keys())).catch(() => null);
    // a stamp written since the first read may have expired already: every search runs again
    const outlived = dedupStampsOutlived(dedupStampsReadAt, Date.now());
    if (outlived) sequencerMetrics.mapEvent('dedup_stamps_outlived');
    const { stale, changedKeys } = stampsNow && !outlived
      ? staleDedupSearches(dedupLockKeyOfSearch, dedupStampsBefore, stampsNow)
      : { stale: Array.from(dedupLockKeyOfSearch.keys()), changedKeys: dedupStampsBefore.size };
    stale.forEach((key) => dedupPrefetch.delete(key));
    if (changedKeys > 0) sequencerMetrics.mapEvent('dedup_stamp_changed', changedKeys);
    if (stale.length > 0) sequencerMetrics.mapEvent('dedup_research', stale.length);
  }
  await timed('locked_dedup', () => prefetchRelationDedup(context, batch));
  await timed('locked_relation_bases', () => loadRelationUpsertBases(context));
  sequencerMetrics.phase('resolve_locked', (Date.now() - t0) / 1000, m0);
  return [];
};

// D4: one lock set per batch, mirroring every direct-path acquisition: input ids, stored
// instance ids of the resolved upsert targets, impacted relationship endpoints. New standard
// ids on rename are the unpredictable rest: the nested lock site real-locks them.
// fix 2026-09-22: candidates AND referenced ids, with their pre-resolved instance ids (see
// computeBatchLockKeys); the ids written during the batch are added live by applyGroup
const peekInstanceIds = (id: string) => {
  const element = sequencerIdentityMap.peekBare(id);
  return element ? getInstanceIds(element) : null;
};
// increment 2026-09-24: the relation's own ids, computable when both endpoints are in the map
// (same construction as the dedup prefetch: entity_type is required by getInputIds)
const relationOwnIds = (leader: { input: Record<string, any> }) => {
  const { fromId, toId, relationship_type: relationshipType } = leader.input;
  if (typeof fromId !== 'string' || typeof toId !== 'string' || typeof relationshipType !== 'string') return null;
  const from = sequencerIdentityMap.peekBare(fromId);
  const to = sequencerIdentityMap.peekBare(toId);
  if (!from || !to) return null;
  try {
    return getInputIds(relationshipType, { ...leader.input, entity_type: relationshipType, from, to }, false);
  } catch {
    return null; // underspecified input: the apply-time lock site takes its real lock as today
  }
};
// task 0040 defect 2: the document a relation's dedup may land on, when both endpoints are resolved
const relationDedupKey = (leader: { input: Record<string, any> }) => {
  const { fromId, toId, relationship_type: relationshipType } = leader.input;
  if (typeof fromId !== 'string' || typeof toId !== 'string' || typeof relationshipType !== 'string') return null;
  const from = sequencerIdentityMap.resolveInternalId(fromId);
  const to = sequencerIdentityMap.resolveInternalId(toId);
  return from && to ? relationDedupLockKey(relationshipType, from, to) : null;
};
const batchLockKeys = (groups: CoalesceGroup[]): string[] => computeBatchLockKeys(
  groups,
  peekInstanceIds,
  (id) => sequencerIdentityMap.resolveInternalId(id),
  relationOwnIds,
);
// task 0040 defect 1: the relation endpoints the plan resolved, shared against a merge (sequencer-endpoint-shares.ts)
const relationEndpointIds = (groups: CoalesceGroup[]): string[] => groups
  .filter(({ leader }) => leader.kind === 'relation')
  .flatMap(({ leader }) => [leader.input.fromId, leader.input.toId])
  .map((id) => (typeof id === 'string' ? sequencerIdentityMap.resolveInternalId(id) : null))
  .filter((id): id is string => typeof id === 'string');
// task 0040 multi_writer step 2: what the batch locks in Redis (sequencer-batch-lock.ts)
// task 0040: a label the map knows exists, the apply only references it (object-label_to is not
// impacted, nothing writes the label): not locked as creatable
const creatableIds = (input: Record<string, any>) => creatableNestedIds(input, (id) => sequencerIdentityMap.resolveInternalId(id) !== null);
const ownLockKeys = (groups: CoalesceGroup[]): string[] => computeOwnLockKeys(groups, peekInstanceIds, relationOwnIds, creatableIds, relationDedupKey);

// Stage E: a successful apply is only PENDING until the batch's writes are flushed and
// refreshed: its promise resolves (and its outcome counts as applied/coalesced) at commit,
// so workers act strictly after ES visibility. Apply-time exceptions still reject immediately.
interface PendingResolution {
  leader: SequencerIntent;
  absorbed: SequencerIntent[];
  result: any;
}

// strip probe (2026-09-24): a soft reference stripped during an apply (inputResolveRefs could
// not resolve it) or at plan time (member dead), handed to the loop for origin classification
type StripProbeInput = { targetRef: string; relType: string; ownerType: string; phase: 'apply' | 'plan' };

const applyGroup = async (
  group: CoalesceGroup,
  writtenIds: string[],
  pendings: PendingResolution[],
  strippedInputs: StrippedRefInput[],
  onFailure: (group: CoalesceGroup, err: unknown) => void,
  recordPhase = true,
  onStripped?: (strip: StripProbeInput) => void,
): Promise<boolean> => {
  const { leader, absorbed } = group;
  const t0 = Date.now();
  const m0 = recordPhase ? sequencerMetrics.mark() : undefined;
  let success = true;
  // s9.12.3 strip-and-reconcile: the per-apply sink travels by reference on the apply's scoped
  // context, so concurrent applies of one batch each collect their own strips. Strips from
  // nested re-entrant creates land in the same sink and get attributed to the leader element
  // (documented POC approximation).
  const stripSink: StrippedRef[] = [];
  const noopSink = new Map<string, object>();
  // task 0050: the head of a chain hands its result, as a with-refs basis, to the next step
  const basisSink = group.basisForNext ? new Map<string, object>() : undefined;
  // task 0050: whether the apply buffered writes (wroteSince)
  const writes = getCurrentWriteBuffer();
  const writesBefore = writes?.writeCount() ?? 0;
  try {
    const result = await leader.apply(stripSink, SEQUENCER_CONFIG.noopMemo ? noopSink : undefined, basisSink);
    const element = result?.element ?? result;
    if (element?.internal_id) {
      // task 0040: an upsert that changed nothing wrote nothing, its target is not re-ingested and
      // it may be memoized
      const noopBasis = SEQUENCER_CONFIG.noopMemo ? isNoopOfServedBasis(noopSink, element.internal_id, (id) => sequencerIdentityMap.withRefsBasisOf(id)) : null;
      const noop = noopBasis !== null;
      if (noopSink.has(element.internal_id)) sequencerMetrics.mapEvent(noop ? 'noop_memo_seen' : 'noop_memo_basis_mismatch');
      if (noopDiagOn() && leader.kind === 'entity') {
        let outcome: 'applied_noop' | 'applied_write' | 'applied_create' = 'applied_create';
        if (noop) outcome = 'applied_noop';
        else if (sequencerIdentityMap.hasWithRefs(element.internal_id)) outcome = 'applied_write';
        noopDiag.count(leader.type, outcome, noopMemoKeys.get(leader) ?? null);
      }
      // read-your-writes for later intents of THIS batch (E2); evicted at commit (D4a).
      // P2 chaining (s9.7): when a with-refs basis already existed (the element predates
      // the batch, so this apply was an upsert whose result merges attributes and refs),
      // the result REPLACES the basis: the next chain step diffs against it instead of the
      // stale stored element. A creation result is never a valid basis (buildEntityData
      // strips the ref input fields): bare ingest, unless the head of a chain handed its basis
      // (task 0050, chain_creations: a creation's own, or an upsert's result read with its refs).
      if (noopBasis !== null) recordNoop(group, result, noopBasis, stripSink);
      else {
        sequencerIdentityMap.ingestWritten(element, sequencerIdentityMap.hasWithRefs(element.internal_id), basisSink?.get(element.internal_id), wroteSince(writes, writesBefore));
      }
      // fix 2026-09-22: the written element's ids join the batch lock's held set, so a later
      // apply of this batch (a relation to an endpoint created here) does not take a real lock
      // on an internal id the batch lock could not predict
      const batchLock = getCurrentBatchLock();
      getInstanceIds(element).forEach((id: string) => {
        if (noop) noopTargetIds.push(id);
        else writtenIds.push(id);
        if (batchLock) batchLock.heldKeys.add(id);
      });
      // s9.12.3 strip-and-reconcile: refs stripped during THIS apply (pushed into the
      // sink by inputResolveRefs) become pending-ref inputs, persisted with the batch at
      // flush time so the debt commits with the accepted write.
      stripSink.forEach((s) => {
        strippedInputs.push({
          ownerId: element.internal_id,
          ownerType: element.entity_type,
          relType: s.relType,
          targetRef: s.targetRef,
          userId: leader.user.id,
          user: leader.user,
        });
        onStripped?.({ targetRef: s.targetRef, relType: s.relType, ownerType: element.entity_type, phase: 'apply' });
      });
      // Verdict 31 fix: plan-time member-dead strips (s9.10.2) feed the SAME pending
      // store. The member was declared dead on a bounded wait, but a late member DOES
      // land (proven: this was the dominant estate loss family), and the commit-time
      // match or the sweeper then restores the edge. Input key -> databaseName through
      // the schema; an unmapped key is logged, never silently dropped.
      [leader, ...absorbed].forEach((intent) => {
        (intent.deadStrippedRefs ?? []).forEach(({ inputKey, refId }) => {
          const ref = schemaRelationsRefDefinition.getRelationRef(element.entity_type, inputKey);
          if (ref?.databaseName) {
            // task 0040 contention diag: a target already known here landed before its record exists,
            // only the sweeper can restore the edge
            if (SEQUENCER_CONFIG.contentionDiag && sequencerIdentityMap.resolveInternalId(refId)) {
              logApp.info('[SEQUENCER] dead-stripped ref already resolvable at record', { type: element.entity_type, refId });
            }
            strippedInputs.push({
              ownerId: element.internal_id,
              ownerType: element.entity_type,
              relType: ref.databaseName,
              targetRef: refId,
              userId: intent.user.id,
              user: intent.user,
            });
            onStripped?.({ targetRef: refId, relType: ref.databaseName, ownerType: element.entity_type, phase: 'plan' });
          } else {
            logApp.warn('[SEQUENCER] dead-stripped ref without relation mapping, not recorded', {
              type: element.entity_type, inputKey, refId,
            });
          }
        });
        intent.deadStrippedRefs = undefined;
      });
    }
    pendings.push({ leader, absorbed, result });
  } catch (err) {
    success = false;
    onFailure(group, err);
  }
  // task 0050: settled (its result ingested, or failed): the elements it claimed are free for the next applies
  releaseClaims(stripSink);
  if (recordPhase) sequencerMetrics.phase('apply', (Date.now() - t0) / 1000, m0);
  return success;
};

const runBatchLoop = async () => {
  await startIdentityMapInvalidation();
  if (SEQUENCER_CONFIG.stripReconcile) {
    registerPendingRefsEsOps({
      indexExists: (index) => elIndexExists(index),
      // multi_writer: the platforms start together, the second creation finds the index created
      createIndex: (index, mappingProperties) => elCreateIndexWithMapping(index, mappingProperties).catch(ignoreIndexAlreadyExists),
      putMapping: (index, mappingProperties) => elPutIndexMappingProperties(index, mappingProperties),
      bulk: async (body) => {
        const esContext = executionContext('sequencer', SYSTEM_USER);
        return elRawBulk(esContext, { body });
      },
      search: async (query) => {
        const esContext = executionContext('sequencer', SYSTEM_USER);
        return elRawSearch(esContext, SYSTEM_USER, null, query);
      },
      findExisting: async (ids) => {
        const esContext = executionContext('sequencer', SYSTEM_USER);
        const elements = await inPackets(ids, (packet) => elFindByIds(esContext, SYSTEM_USER, packet, { searchCaller: 'sequencer_pending_refs' }) as Promise<any[]>);
        const known = new Set(elements.flatMap((element) => getInstanceIds(element)));
        return new Set(ids.filter((id) => known.has(id)));
      },
    });
    await initPendingRefs();
  }
  // retry-gap option 1: hard-ref retention store (used by intents whose context asks for it,
  // today the chunk intake manager's)
  registerPendingIntentsEsOps({
    indexExists: (index) => elIndexExists(index),
    createIndex: (index, mappingProperties) => elCreateIndexWithMapping(index, mappingProperties).catch(ignoreIndexAlreadyExists),
    putMapping: (index, mappingProperties) => elPutIndexMappingProperties(index, mappingProperties),
    bulk: async (body) => {
      const esContext = executionContext('sequencer', SYSTEM_USER);
      return elRawBulk(esContext, { body });
    },
    search: async (query) => {
      const esContext = executionContext('sequencer', SYSTEM_USER);
      return elRawSearch(esContext, SYSTEM_USER, null, query);
    },
  });
  await initPendingIntents();
  logApp.info('[SEQUENCER] batch loop started');
  loopReadyResolve();
  // Deferral lanes, RESIDUAL since P2 merge-fold (plan 0009 s9.7): same-target different-input
  // ENTITY writes now chain within one batch (each step diffing against the predecessor's
  // in-memory result), so the lanes only carry the non-foldable rest: relations, writes on a
  // same-batch creation, enforced-reference commits, replay contexts, forceDirect companions.
  // Lane form kept from the batchEwp-a diagnosis (2026-08-25): per-canonical-target FIFO,
  // at most ONE per target re-admitted per batch, so a backlog never recycles through
  // pre-resolve + plan every cycle.
  // B10 (2026-09-16): lanes with event-driven wake-up, see sequencer-lanes.ts. A deferral
  // that waits on a queued (or deferred) producer takes no batch slot until the producer
  // settles; re-admissions are capped per cycle and the queue always keeps its share.
  const lanes = new DeferredLanes();
  queue.setExternalLoad(() => ({ count: lanes.size(), bytes: lanes.sizeBytes() }));
  const deferToLane = (intent: SequencerIntent, waitingOn?: string[]) => {
    const laneKey = canonicalKey(intent, (id) => sequencerIdentityMap.resolveInternalId(id));
    lanes.defer(laneKey, intent, waitingOn);
  };
  const laneAdmitCap = Math.max(1, Math.floor(SEQUENCER_CONFIG.maxBatchSize * SEQUENCER_CONFIG.deferredReadmitRatio));
  // own ids only (fix 2026-09-21): a settled relation does not wake the waiters of its endpoints
  const settledIds = (intents: SequencerIntent[]): string[] => intents.flatMap((i) => intentOwnIds(i));
  // task 0040 lead 36: the parked set; each intent carries its park clock (sequencer-park-book.ts)
  const parkBook = new ParkBook(SEQUENCER_CONFIG.parkDeadlineMs);
  let rootFailureSamples = 0; // s9.9.3 bounded root-attribution sampling
  // resolve-ahead: intents grabbed from the queue during the previous batch's commit,
  // their identity-map entries already warmed; they enter this cycle's batch first-class
  let carried: SequencerIntent[] = [];
  let currentBatch: SequencerIntent[] = [];
  // the cycle under way since its drain, timed up to the start of the next one whatever path ends it
  let cycle: { cut: BatchCut; start: number; mark: ReturnType<typeof sequencerMetrics.mark> } | null = null;
  wakeLanesLanded = (ids) => lanes.wake(ids, 'landed');
  loopSnapshot = () => ({
    batchIds: new Set(currentBatch.flatMap((i) => intentOwnIds(i))),
    parkedIds: new Set(parkBook.intents().flatMap((i) => intentOwnIds(i))),
    carriedIds: new Set(carried.flatMap((i) => intentOwnIds(i))),
    parked: parkBook.size(),
    batch: currentBatch.length,
    lanes: lanes.size(),
    hasLaneResident: (id: string) => lanes.hasResident(id),
  });
  for (;;) {
    if (cycle) {
      sequencerMetrics.batchCycleEnded(cycle.cut, (Date.now() - cycle.start) / 1000, cycle.mark);
      cycle = null;
    }
    // 1. assemble: one deferred intent per target lane first; when nothing at all is
    // pending, wait for an arrival or the nearest parking deadline (never re-plan a pure
    // parked set in a tight loop); then the parked intents (they re-plan each cycle) and a
    // drain of the queue.
    const batch: SequencerIntent[] = [];
    currentBatch = batch;
    const admission = lanes.admit(laneAdmitCap);
    admission.intents.forEach((intent) => batch.push(intent));
    const exhaustedIds = new Set(admission.exhausted.map((i) => i.id));
    if (admission.intents.length > 0) queue.notifySlot();
    carried.forEach((intent) => batch.push(intent));
    carried = [];
    if (batch.length === 0 && queue.size() === 0) {
      const nearestDeadline = parkBook.nearestDeadline();
      const first = nearestDeadline === null
        ? await queue.take()
        : await queue.takeWithTimeout(nearestDeadline - Date.now());
      if (first) {
        sequencerMetrics.queueWait((Date.now() - first.arrivedAt) / 1000);
        batch.push(first);
      }
    }
    parkBook.take().forEach((intent) => batch.push(intent));
    // Gather window (§2.6): when service rate ~ arrival rate the self-clocking fixed point
    // collapses to ~1-intent batches (batchD-b measured mean 1.3), which voids coalescing,
    // in-batch ordering and pre-resolution amortization. A bounded wait before the drain
    // re-forms real batches. Skipped when the queue already fills the batch: saturation
    // keeps pure self-clocking with no added latency.
    if (SEQUENCER_CONFIG.gatherWindowMs > 0
      && batch.length + queue.size() < SEQUENCER_CONFIG.maxBatchSize) {
      await new Promise<void>((resolve) => {
        setTimeout(resolve, SEQUENCER_CONFIG.gatherWindowMs);
      });
    }
    // B10: whatever the lanes and the parked set assembled, the queue gets at least its
    // share of the cap every cycle (a batch may exceed the cap by that share): the queued
    // producers the waiters depend on are always reached
    // task 0040 no-op tag: the cap and the drain count weighted slots (a likely no-op takes none under
    // noop_tag_caps), the cycle holds at most the ceiling and the batch bytes, the queue share aside
    // queue wait is recorded on FIRST entry into a batch only (deferred and parked
    // re-entries would recount and dominate the histogram)
    const cut = drainQueue(batch, () => queue.tryPop(), {
      maxBatchSize: SEQUENCER_CONFIG.maxBatchSize,
      queueShare: laneAdmitCap,
      ceiling: noopTagCeiling(),
      maxBytes: noopTagMaxBytes(),
      weightOf: noopTagWeight,
      onTaken: (next) => sequencerMetrics.queueWait((Date.now() - next.arrivedAt) / 1000),
    });
    if (batch.length === 0) continue;
    sequencerMetrics.batchCut(cut, batch.reduce((acc, intent) => acc + noopTagWeight(intent), 0), batch.length);
    cycle = { cut, start: Date.now(), mark: sequencerMetrics.mark() };
    sequencerMetrics.queueDepth(queue.size());
    notifyQueueTaken();
    // task 0040: the intents a recorded no-op settles leave the batch before any resolution
    if (SEQUENCER_CONFIG.noopMemo) {
      const onOutcome = noopDiagOn() ? (intent: SequencerIntent, outcome: NoopDiagOutcome, key: string | null) => noopDiag.count(intent.type, outcome, key) : undefined;
      const tMemo = Date.now();
      const mMemo = sequencerMetrics.mark();
      const { hits, rest, misses } = await takeNoopMemoHits(batch, noopMemo, noopVersionsOf, noopMemoKeys, noopMemoTypes, onOutcome)
        .catch((err) => {
          logApp.warn('[SEQUENCER] no-op memo versions unreadable, the batch applies', { cause: err });
          return { hits: [], rest: batch, misses: null };
        });
      sequencerMetrics.phase('noop_memo', (Date.now() - tMemo) / 1000, mMemo);
      if (noopTagCapsOn()) {
        const tagMisses = rest.filter((intent) => intent.likelyNoop).length;
        if (tagMisses > 0) sequencerMetrics.mapEvent('noop_tag_miss', tagMisses);
      }
      if (misses) recordNoopMemoMisses(misses);
      if (hits.length > 0) {
        batch.length = 0;
        rest.forEach((intent) => batch.push(intent));
        settleNoopHits(hits);
        lanes.wake(settledIds(hits.map(({ intent }) => intent)), 'landed');
        if (batch.length === 0) continue;
      }
    }
    // 2. pre-resolve (optimization: on failure the batch still applies through ES)
    try {
      sequencerIdentityMap.beginBatch(Date.now());
      clearClaims();
      await preResolveBatch(batch);
    } catch (err) {
      logApp.error('[SEQUENCER] batch pre-resolution failed, applying without it', { cause: err });
    }
    // 3. plan: phases, dependency order, parking, coalescing
    const now = Date.now();
    // past their park deadline, or B10: waited too long in a lane; either way for good, apply as-is
    const { forceDirect, newlyExpired } = parkBook.expire(batch, exhaustedIds, now);
    newlyExpired.forEach(({ intent, waitedMs }) => {
      sequencerMetrics.intent('expired', intent.kind);
      sequencerMetrics.parked(waitedMs / 1000);
    });
    // retry-gap option 1: creations to RETAIN (pending intents) instead of rejecting, settled
    // after the apply phase, once persisted (a chunk ack must never outrun the recorded debt)
    const deferrals: { intent: SequencerIntent; absorbed: SequencerIntent[]; missing: string[]; err: unknown }[] = [];
    // Every exit of the cycle settles the deferrals (liveness fix 2026-09-25): a cycle whose
    // plan holds dead-member relations and nothing to apply used to `continue` before this
    // block, so their promises never settled and their chunks were never acked (two chunks
    // hung for 30 min on the full mix at apply_concurrency 8, once at 16 on mix140k).
    const settleDeferrals = async () => {
      if (deferrals.length === 0) return;
      let retained = false;
      try {
        retained = await deferIntents(deferrals.map(({ intent, missing }) => ({ intent, missing })));
      } catch (deferErr) {
        logApp.error('[SEQUENCER] pending intents persistence failed, rejecting as today', { cause: deferErr });
      }
      deferrals.forEach(({ intent, absorbed, missing, err }) => {
        const outcome = retained ? DeferredMissingReferenceError({ unresolvedIds: missing, doc_code: 'ELEMENT_NOT_FOUND' }) : err;
        sequencerMetrics.intent(retained ? 'retained' : 'failed', intent.kind);
        intent.reject(outcome);
        absorbed.forEach((a) => {
          sequencerMetrics.intent(retained ? 'retained' : 'failed', a.kind);
          a.reject(outcome);
        });
        // B10: a retained or failed producer will not land in this run: its waiters re-plan
        lanes.wake(settledIds([intent, ...absorbed]), 'failed');
      });
      deferrals.length = 0;
    };
    const hardRefIds = (intent: SequencerIntent): string[] => [intent.input.fromId, intent.input.toId]
      .filter((id): id is string => typeof id === 'string' && id.length > 0);
    const writtenIds: string[] = [];
    // written-index probe (2026-09-21): where does a reference missing at apply come from?
    // written_*: this batch already applied its producer (in_map: the map still holds it, so
    // the resolver never asked the map; evicted: a mid-batch invalidation dropped it);
    // in_batch: the producer is co-batched but not applied yet, or failed; outside: not in
    // this batch at all. Says whether a batch-local written index has anything to close.
    let batchOwnIds: Set<string> | null = null;
    const classifyMissing = (missing: string[], outcome: 'parked' | 'deferred' | 'failed' | 'final' | 'stripped') => {
      const own = batchOwnIds ?? new Set<string>(plan.order.flatMap((g) => [g.leader, ...g.absorbed].flatMap((i) => intentOwnIds(i))));
      batchOwnIds = own;
      const written = new Set(writtenIds);
      missing.forEach((id) => {
        let origin = 'outside';
        if (written.has(id)) origin = sequencerIdentityMap.peekBare(id) ? 'written_in_map' : 'written_evicted';
        else if (own.has(id)) origin = 'in_batch';
        sequencerMetrics.missingRefOrigin(origin, outcome);
        if (origin !== 'outside' && missingInBatchSamples < 20) {
          missingInBatchSamples += 1;
          logApp.info('[SEQUENCER] missing reference produced in this batch', { id, origin, outcome });
        }
      });
    };
    // strip probe (2026-09-24): the single wave per chunk left ~90 soft refs stripped at apply on
    // MITRE (course-of-action -> pre-created labels, producer in the same batch) that the written
    // index does not close. Same origin classes as above, plus the discriminators of the moment:
    // is the target written in this batch, still in the map, resolvable, co-batched, queued, in a lane.
    const probeStripped = (strip: StripProbeInput) => {
      classifyMissing([strip.targetRef], 'stripped');
      if (stripSamples >= 40) return;
      stripSamples += 1;
      const own = batchOwnIds ?? new Set<string>();
      logApp.info('[SEQUENCER] soft reference stripped', {
        target: strip.targetRef,
        relType: strip.relType,
        ownerType: strip.ownerType,
        phase: strip.phase,
        written: writtenIds.includes(strip.targetRef),
        inMap: sequencerIdentityMap.peekBare(strip.targetRef) !== null,
        resolvable: sequencerIdentityMap.resolveInternalId(strip.targetRef) !== null,
        inBatch: own.has(strip.targetRef),
        queued: queue.hasCandidate(strip.targetRef),
        inLane: lanes.hasResident(strip.targetRef),
      });
    };
    const t0 = Date.now();
    const m0 = sequencerMetrics.mark();
    const plan = buildBatchPlan(batch, (id) => sequencerIdentityMap.resolveInternalId(id), forceDirect, {
      parkSoftRefs: SEQUENCER_CONFIG.parkSoftRefs,
      memberWaitLimit: SEQUENCER_CONFIG.memberWaitLimit,
      coalesce: SEQUENCER_CONFIG.coalesce,
      chainCreations: SEQUENCER_CONFIG.chainCreations,
      queueHas: (id) => queue.hasCandidate(id) || lanes.hasResident(id), // s9.8.3 queue index + B10 lane residents
    });
    sequencerMetrics.phase('order', (Date.now() - t0) / 1000, m0);
    if (plan.chainedSteps > 0) sequencerMetrics.chainSteps(plan.chainedSteps);
    // s9.12.1 relatedness instrumentation: in-batch dependsOn edges (dependents co-batched
    // with their producers) and distinct sources (bundle proxy at prefetch=1) per batch.
    const inBatchEdges = plan.order.reduce((n, g) => n + (g.dependsOn?.length ?? 0), 0);
    const distinctSources = new Set(batch.map((intent) => intent.source)).size;
    sequencerMetrics.batchRelatedness(inBatchEdges, distinctSources);
    // s9.8.2 "member dead": the ref was declared in-bundle and its producer never showed
    // up within the bounded wait: it failed its own creation, no retry can help. Reject
    // NOW with the FINAL error code (distinct from MISSING_REFERENCE_ERROR on purpose):
    // pycti's retry classifier reports the object once and drops it, no retry budget burnt.
    // task 0040 contention diag: where the producer of a member declared dead is when the plan gives up
    const logMemberDead = (intent: SequencerIntent, ids: string[], hard: boolean) => {
      if (!SEQUENCER_CONFIG.contentionDiag) return;
      const own = new Set(batch.flatMap((i) => intentOwnIds(i)));
      const memberWhere = (id: string): string => {
        if (sequencerIdentityMap.resolveInternalId(id)) return 'resolvable';
        if (own.has(id)) return 'in_batch';
        if (queue.hasCandidate(id)) return 'queued';
        if (lanes.hasResident(id)) return 'lane';
        return 'not_in_loop';
      };
      logApp.info('[SEQUENCER] member dead diag', {
        type: intent.type,
        kind: intent.kind,
        hard,
        source: intent.source,
        replans: intent.replans ?? 0,
        waitAttempts: intent.memberWaitAttempts ?? 0,
        ageMs: Date.now() - intent.arrivedAt,
        members: ids.map((id) => ({ id, where: memberWhere(id) })),
      });
    };
    plan.finalMissing.forEach(({ intent, missing }) => {
      logMemberDead(intent, missing, true);
      classifyMissing(missing, 'final');
      sequencerMetrics.memberDead();
      const err = MissingReferenceFinalError({ unresolvedIds: missing, doc_code: 'ELEMENT_NOT_FOUND' });
      // retry-gap option 1: a "dead" member is usually just LATE (verdict 31): retain the
      // creation when the caller asked for it, it lands when the member does or expires visibly
      if (intent.context?.deferMissingRefs && pendingIntentsAccepting()) {
        deferrals.push({ intent, absorbed: [], missing, err });
        return;
      }
      sequencerMetrics.intent('failed', intent.kind);
      intent.reject(err);
      lanes.wake(intentOwnIds(intent), 'failed');
    });
    // s9.10.2: dead SOFT member refs were stripped in the plan; the intents apply without
    // them. Counted per stripped id; first occurrences sampled for live diagnosis.
    plan.strippedDead.forEach(({ intent, stripped }) => {
      logMemberDead(intent, stripped, false);
      sequencerMetrics.memberDeadStripped(stripped.length);
      if (strippedSamples < 20) {
        strippedSamples += 1;
        logApp.info('[SEQUENCER] dead member refs stripped', {
          type: intent.type,
          kind: intent.kind,
          stripped: stripped.slice(0, 5),
        });
      }
    });
    plan.deferred.forEach(({ intent, reason, waitingOn }) => {
      deferToLane(intent, waitingOn);
      sequencerMetrics.intent('deferred', intent.kind);
      sequencerMetrics.deferReason(reason);
      // P2 diagnosis: sample the first refusals with every predicate clause, so a live run
      // tells WHY chains are refused without guesswork
      if (deferSamples < 20) {
        deferSamples += 1;
        logApp.info('[SEQUENCER] defer sample', {
          reason,
          type: intent.type,
          candidates: intent.candidateIds.slice(0, 3),
          resolved: intent.candidateIds.slice(0, 3).map((id) => sequencerIdentityMap.resolveInternalId(id) !== null),
          refsOpts: intent.opts?.references?.length ?? 0,
          eventId: intent.context?.eventId ?? null,
          syncUpsert: intent.context?.synchronizedUpsert ?? false,
        });
      }
    });
    // v3.1: deadline anchored at PARK time (anchoring at arrivedAt pre-consumed the window for intents that
    // lived in lanes or retries first: 95% expired in ~0.35 s); task 0040 lead 36: at the FIRST park only
    const parkRouting = parkBook.route(plan, now);
    parkRouting.fresh.forEach((intent) => sequencerMetrics.intent('parked', intent.kind));
    // unparked: it left its park wait (its reference resolved: it applies, or it waits in its lane)
    parkRouting.unparked.forEach(({ waitedMs }) => sequencerMetrics.parked(waitedMs / 1000));
    if (plan.order.length === 0) {
      await settleDeferrals(); // dead-member retentions of a cycle with nothing to apply
      sequencerMetrics.batchCommitted(0);
      continue;
    }
    // 4. one batch lock over the predicted key set; multi_writer: Redis locks the batch's own
    // keys only, the batch holds the full set (heldKeys below)
    let heldKeys = batchLockKeys(plan.order);
    let lockKeys = SEQUENCER_CONFIG.multiWriter ? ownLockKeys(plan.order) : heldKeys;
    // task 0040 partial acquire: the groups carried to the next batch because another platform held one
    // of their keys (first of the next batch, before the replanned and lock-refused ones)
    const partialCarried: SequencerIntent[] = [];
    // task 0040 multi_writer: the planned intents start a new cycle (first of the next batch)
    const replanNext = () => {
      const planned = plan.order.flatMap(({ leader, absorbed }) => [leader, ...absorbed]);
      planned.forEach((intent) => {
        intent.replans = (intent.replans ?? 0) + 1;
      });
      carried = [...partialCarried, ...planned];
    };
    // partial acquire: one try on the whole set; refused, the held keys tell which groups to carry and
    // the rest is locked with the usual wait (a key taken in between is waited for as before)
    const acquirePartial = async () => {
      try {
        return await lockResources(lockKeys, { ...batchLockArgs(), retryCount: 0 });
      } catch (err) {
        if (!isLockError(err)) throw err;
      }
      const held = new Set(await lockedResources(lockKeys).catch(() => [] as string[]));
      const { kept, carried: carriedGroups } = splitPlanOnHeldKeys(plan.order, (group) => ownLockKeys([group]), held, PARTIAL_CARRY_LIMIT);
      if (carriedGroups.length > 0) {
        carriedGroups.forEach(({ leader, absorbed }) => [leader, ...absorbed].forEach((intent) => {
          intent.replans = (intent.replans ?? 0) + 1;
          intent.partialCarries = (intent.partialCarries ?? 0) + 1;
          partialCarried.push(intent);
        }));
        plan.order = kept;
        heldKeys = batchLockKeys(plan.order);
        lockKeys = ownLockKeys(plan.order);
        sequencerMetrics.mapEvent('partial_acquire');
        sequencerMetrics.mapEvent('partial_carried_groups', carriedGroups.length);
      }
      return acquireBatchLock(lockKeys);
    };
    let lock;
    try {
      lock = SEQUENCER_CONFIG.multiWriter && SEQUENCER_CONFIG.partialAcquire ? await acquirePartial() : await acquireBatchLock(lockKeys);
    } catch (err: any) {
      // multi_writer: another platform held a key past the lock's retry budget, the batch waits
      // its turn again instead of failing its intents (the workers' clients would retry them)
      if (SEQUENCER_CONFIG.multiWriter && isLockError(err)) {
        sequencerMetrics.mapEvent('lock_retry');
        replanNext();
        await settleDeferrals();
        continue;
      }
      plan.order.forEach(({ leader, absorbed }) => {
        sequencerMetrics.intent('failed', leader.kind);
        leader.reject(err);
        absorbed.forEach((a) => {
          sequencerMetrics.intent('failed', a.kind);
          a.reject(err);
        });
      });
      carried = partialCarried;
      await settleDeferrals();
      continue;
    }
    if (SEQUENCER_CONFIG.multiWriter) {
      let found: any[] = [];
      try {
        found = await resolveUnderLock(plan.order.flatMap(({ leader, absorbed }) => [leader, ...absorbed]));
      } catch (err) {
        logApp.error('[SEQUENCER] resolution under the batch lock failed, applying without it', { cause: err });
      }
      // an id the batch planned to create exists now: written by another platform since the
      // resolution, the batch resolves and plans again
      if (found.length > 0) {
        sequencerMetrics.mapEvent('recheck_conflict', found.length);
        sequencerIdentityMap.ingestBare(found);
        await lock.unlock();
        replanNext();
        await settleDeferrals();
        continue;
      }
    }
    const shares = SEQUENCER_CONFIG.multiWriter ? newEndpointShares() : undefined;
    const writtenDedupKeys = SEQUENCER_CONFIG.multiWriter ? new Set<string>() : undefined;
    if (shares) {
      await preShareEndpoints(shares, relationEndpointIds(plan.order))
        .catch((err) => logApp.warn('[SEQUENCER] relation endpoints not pre-shared, shared at apply', { cause: err }));
    }
    const stopShareRenewal = startEndpointShareRenewal(shares);
    setCurrentBatchLock({
      heldKeys: new Set(SEQUENCER_CONFIG.multiWriter ? [...heldKeys, ...lockKeys] : lockKeys),
      signal: lock.signal,
      onMiss: recordLockMiss,
      noWait: SEQUENCER_CONFIG.multiWriter,
      shares,
      writtenDedupKeys,
    });
    // step B2: the relation-dedup keys this batch held, and those of the relations it created or a merge of it
    // moved, are stamped once its writes are refreshed and before their release, so a platform that searched
    // them before its lock searches again. Every multi_writer platform stamps, whatever its own
    // dedup_before_lock: the knob may differ across platforms. Once per batch.
    let dedupKeysStamped = false;
    const stampDedupKeys = async () => {
      if (!SEQUENCER_CONFIG.multiWriter || dedupKeysStamped) return;
      dedupKeysStamped = true;
      const stamped = new Set([...lockKeys.filter((key) => key.startsWith('relation-dedup:')), ...(writtenDedupKeys ?? [])]);
      await bumpLockStamps(Array.from(stamped), DEDUP_STAMP_TTL_S)
        .catch((err) => logApp.warn('[SEQUENCER] dedup stamps not written, another platform may miss a dedup', { cause: err }));
    };
    // 5. apply leaders one at a time (C6) with the Stage E write buffer armed, then commit:
    // flush the buffered writes (one docs bulk + one side/update bulk + ONE refresh), push the
    // buffered events in application order, and only then resolve the intents' promises.
    // v3.1 apply-failure policy: a MISSING_REFERENCE_ERROR (thrown by inputResolveRefs
    // BEFORE any write) on a non-expired intent re-parks it instead of rejecting: the
    // reference is usually in flight, and the plan-time predicate cannot see every
    // plan->apply coherence gap. Anything else, or an exhausted deadline, rejects as today.
    // multi_writer step 2: the groups an apply-time lock refused, first of the next batch
    const lockReplans: SequencerIntent[] = [];
    const onApplyFailure = (group: CoalesceGroup, err: unknown) => {
      const { leader, absorbed } = group;
      // task 0050: a ref change on an element this batch already wrote, or an upsert of it with no basis in the map,
      // refused before any write: back to its lane
      if (isRefChangeInBatch(err)) {
        [leader, ...absorbed].forEach((intent) => {
          deferToLane(intent);
          sequencerMetrics.intent('deferred', intent.kind);
          sequencerMetrics.deferReason(refusalReason(err));
        });
        return;
      }
      // multi_writer step 2: an apply-time lock site found a key held by another platform (tried
      // once, sequencer-batch-lock.ts): the group starts a new cycle, the key locked up front
      if (SEQUENCER_CONFIG.multiWriter && isLockError(err)) {
        const keys = lockErrorKeys(err);
        // defect 1: an endpoint merged away by another platform (no lock key: keys is empty), the next
        // cycle resolves it again from ES
        const merged = mergedSourceKeys(err);
        if (merged.length > 0) {
          sequencerIdentityMap.evict(merged);
          sequencerMetrics.mapEvent('apply_merged_endpoint');
        }
        [leader, ...absorbed].forEach((intent) => {
          intent.extraLockKeys = [...new Set([...(intent.extraLockKeys ?? []), ...keys])];
        });
        sequencerMetrics.mapEvent('apply_lock_retry');
        [leader, ...absorbed].forEach((intent) => {
          intent.replans = (intent.replans ?? 0) + 1;
        });
        lockReplans.push(leader, ...absorbed);
        return;
      }
      const isMissingRef = (err as any)?.extensions?.code === 'MISSING_REFERENCE_ERROR';
      const missingIds = (): string[] => {
        const unresolved: unknown = (err as any)?.extensions?.data?.unresolvedIds ?? (err as any)?.data?.unresolvedIds;
        return Array.isArray(unresolved) && unresolved.length > 0 ? unresolved.map(String) : hardRefIds(leader);
      };
      if (SEQUENCER_CONFIG.parkSoftRefs && isMissingRef && !forceDirect.has(leader.id)) {
        const { parked, fresh } = parkBook.parkAfterFailure(leader, absorbed, Date.now());
        if (parked) {
          classifyMissing(missingIds(), 'parked');
          fresh.forEach((intent) => sequencerMetrics.intent('parked', intent.kind));
          return;
        }
      }
      // retry-gap option 1: past its deadline, a creation still missing a hard reference is
      // RETAINED (pending intents store) when the caller asked for it, instead of failing
      // into a retry ladder that no longer exists on the chunk path
      if (isMissingRef && leader.context?.deferMissingRefs && pendingIntentsAccepting()) {
        const missing = missingIds();
        classifyMissing(missing, 'deferred');
        deferrals.push({ intent: leader, absorbed, missing, err });
        return;
      }
      if (isMissingRef) {
        classifyMissing(missingIds(), 'failed');
        // probe 2026-09-24: a MISSING_REFERENCE that reaches this fall-through on a caller
        // with retention should not exist (the branch above retains it); sample the flags
        if (failedFallthroughSamples < 20) {
          failedFallthroughSamples += 1;
          logApp.info('[SEQUENCER] missing reference failed without retention', {
            kind: leader.kind,
            type: leader.type,
            source: leader.source,
            forceDirect: forceDirect.has(leader.id),
            deferMissingRefs: leader.context?.deferMissingRefs ?? null,
            accepting: pendingIntentsAccepting(),
            retry: leader.user?.origin?.call_retry_number ?? null,
            missing: missingIds().slice(0, 3),
          });
        }
      }
      sequencerMetrics.intent('failed', leader.kind);
      leader.reject(err);
      // absorbed asserted the same input on the same target: they fail identically today
      absorbed.forEach((a) => {
        sequencerMetrics.intent('failed', a.kind);
        a.reject(err);
      });
      lanes.wake(settledIds([leader, ...absorbed]), 'failed'); // B10: waiters re-plan
    };
    const strippedInputs: StrippedRefInput[] = [];
    const buffer = new SequencerWriteBuffer();
    const pendings: PendingResolution[] = [];
    let aheadGrab: Promise<SequencerIntent[]> | null = null;
    setCurrentWriteBuffer(buffer);
    try {
      // s9.9 failure-aware execution: a consumer whose in-batch producer failed (or was
      // itself skipped) must NOT apply behind it: it would fail in cascade and burn its
      // worker retry budget (measured on ch16-c: 5.7k cascade retries, estate -1,493).
      // Skipped groups defer one batch (the producer's worker retry usually lands within
      // a cycle), bounded to FAILED_PRODUCER_DEFER_LIMIT; at the limit the group applies
      // through today's path, so degradation is never a new loss class.
      const failedAt: boolean[] = new Array(plan.order.length).fill(false);
      // task 0050: a group refused for a ref change in the batch did not fail: its dependents follow it to the lanes
      // without spending their failed-producer budget (at the limit they would apply ahead of it)
      const refusedAt: boolean[] = new Array(plan.order.length).fill(false);
      const { applyConcurrency } = SEQUENCER_CONFIG;
      const processGroup = async (i: number) => {
        const group = plan.order[i];
        const outcome = producerOutcome(group.dependsOn, refusedAt, failedAt, group.leader.failedProducerDefers ?? 0, FAILED_PRODUCER_DEFER_LIMIT);
        if (outcome === 'refused_producer') {
          failedAt[i] = true;
          refusedAt[i] = true;
          [group.leader, ...group.absorbed].forEach((intent) => {
            deferToLane(intent);
            sequencerMetrics.intent('deferred', intent.kind);
            sequencerMetrics.deferReason('refused_producer');
          });
          return;
        }
        const failedDep = (group.dependsOn ?? []).some((d) => failedAt[d]);
        if (outcome === 'failed_producer') {
          group.leader.failedProducerDefers = (group.leader.failedProducerDefers ?? 0) + 1;
          failedAt[i] = true; // transitive: dependents of a skipped group skip too
          [group.leader, ...group.absorbed].forEach((intent) => {
            deferToLane(intent);
            sequencerMetrics.intent('deferred', intent.kind);
            sequencerMetrics.deferReason('failed_producer');
          });
          return;
        }
        // s9.9.3 root attribution: a failure with NO failed in-batch producer is a
        // cascade ROOT: count it by code and sample the first ones
        const onFailure = (g: CoalesceGroup, err: unknown) => {
          if (isRefChangeInBatch(err)) {
            refusedAt[i] = true;
            onApplyFailure(g, err);
            return;
          }
          if (!failedDep) {
            const code = String((err as any)?.extensions?.code ?? (err as any)?.name ?? 'UNKNOWN');
            sequencerMetrics.rootFailure(code);
            if (rootFailureSamples < 20) {
              rootFailureSamples += 1;
              logApp.info('[SEQUENCER] cascade root failure', {
                code,
                type: g.leader.type,
                kind: g.leader.kind,
                unresolvedIds: (err as any)?.extensions?.data?.unresolvedIds ?? (err as any)?.data?.unresolvedIds ?? null,
              });
            }
          }
          onApplyFailure(g, err);
        };
        const ok = await applyGroup(group, writtenIds, pendings, strippedInputs, onFailure, applyConcurrency <= 1, probeStripped);
        if (!ok) failedAt[i] = true;
      };
      if (applyConcurrency <= 1) {
        // the path measured through the whole study: plan order, one apply at a time
        for (let i = 0; i < plan.order.length; i += 1) await processGroup(i);
      } else {
        // rung 5 (2026-09-21): groups without an in-batch edge between them apply concurrently,
        // level by level (a level's producers are all settled before its consumers start, so
        // the failed-producer skip reads settled state). The writer stays one loop and one
        // commit: only the ES round trips of independent intents overlap, bounded by
        // apply_concurrency. The apply phase is then recorded once per batch (wall time).
        const tApply = Date.now();
        const mApply = sequencerMetrics.mark();
        const groupIntents = (i: number) => [plan.order[i].leader, ...plan.order[i].absorbed];
        const ownIdsOf = (i: number) => new Set<string>(groupIntents(i).flatMap((it) => intentOwnIds(it)));
        const refIdsOf = (i: number) => {
          const ids = new Set<string>();
          groupIntents(i).forEach((it) => {
            if (it.kind === 'relation') [it.input.fromId, it.input.toId].forEach((id) => {
              if (typeof id === 'string') ids.add(id);
            });
            (it.referencedIds ?? []).forEach((id) => ids.add(id));
          });
          return ids;
        };
        const byLevel = groupIndicesByLevel(computeApplyLevels(plan.order, {
          phaseOf: (i) => classifyPhase(plan.order[i].leader), ownIdsOf, refIdsOf,
        }));
        for (let lvl = 0; lvl < byLevel.length; lvl += 1) {
          const indices = byLevel[lvl] ?? [];
          if (indices.length > 0) await runBounded(indices, applyConcurrency, (i) => processGroup(i));
        }
        sequencerMetrics.applyLevels(byLevel.length);
        sequencerMetrics.phase('apply', (Date.now() - tApply) / 1000, mApply);
      }
      setCurrentWriteBuffer(null); // flush must not re-buffer
      // resolve-ahead: while the commit bulk awaits ES, grab the queued intents of the
      // NEXT batch and warm their identity-map entries. The grab happens now (post-apply)
      // so nothing mutates the lanes; the warm's staleness is neutralized by this batch's
      // evict(writtenIds)/clearAbsent in the finally, which runs AFTER the await below.
      if (SEQUENCER_CONFIG.resolveAhead) {
        aheadGrab = (async () => {
          const grabbed: SequencerIntent[] = [];
          fillWeighted(grabbed, () => queue.tryPop(), SEQUENCER_CONFIG.maxBatchSize, noopTagCeiling(), noopTagWeight, (next) => {
            sequencerMetrics.queueWait((Date.now() - next.arrivedAt) / 1000);
          }, { maxBytes: noopTagMaxBytes(), share: 0 });
          if (grabbed.length > 0) {
            try {
              await warmResolveAhead(grabbed);
            } catch (err) {
              logApp.error('[SEQUENCER] resolve-ahead warm failed, batch resolves normally', { cause: err });
            }
          }
          return grabbed;
        })();
      }
      try {
        const tFlush = Date.now();
        const mFlush = sequencerMetrics.mark();
        // retry-gap option 1: persist the retained creations BEFORE their promises settle
        // (the chunk ack must never outrun the recorded debt); a store failure falls back to
        // today's rejection, visibly
        await settleDeferrals();
        if (buffer.indexCalls.length > 0 || buffer.updateOps.length > 0) {
          const flushContext = executionContext('sequencer', SYSTEM_USER);
          await elFlushSequencerWrites(flushContext, SYSTEM_USER, buffer);
        }
        // step B2: stamped as soon as the writes are refreshed, before the events and records (the window of
        // the keys written without being locked, sequencer-endpoint-shares stampWrittenRelations)
        await stampDedupKeys();
        sequencerMetrics.phase('commit', (Date.now() - tFlush) / 1000, mFlush);
        const tEvents = Date.now();
        const mEvents = sequencerMetrics.mark();
        await flushSequencerEvents(buffer.events);
        sequencerMetrics.phase('events', (Date.now() - tEvents) / 1000, mEvents);
        // task 0040: after the flush (its writes are in the versions), before the unlock
        await commitNoopRecords(writtenIds);
        // s9.12.3: persist this batch's strip records BEFORE resolving the intents (the
        // worker ack must never outrun the recorded debt), then match every committed
        // element against the pending population and re-assert the hits (fire-and-forget:
        // the re-assertions re-enter the boundary as normal mutations).
        if (strippedInputs.length > 0) {
          const records = buildPendingRecords(strippedInputs);
          await persistPendingRecords(records);
          // task 0040: a target that landed in an earlier batch is matched by no later commit, the
          // record is re-asserted now instead of waiting for the sweeper
          const landedTargets = records.flatMap((record) => {
            const targetInternalId = sequencerIdentityMap.resolveInternalId(record.target_ref);
            return targetInternalId ? [{ record, targetInternalId }] : [];
          });
          if (landedTargets.length > 0) fireReconcile(landedTargets);
        }
        pendings.forEach(({ result }) => {
          const element = result?.element ?? result;
          const hits = matchCreatedElement(element);
          if (hits.length > 0) fireReconcile(hits);
          // retry-gap option 1: a landed element may be the missing endpoint of retained
          // creations: re-submit them through the boundary (fire-and-forget, sequential)
          const landed = matchLandedIntents(element);
          if (landed.length > 0) fireResubmit(landed);
        });
        pendings.forEach(({ leader, absorbed, result }) => {
          sequencerMetrics.intent('applied', leader.kind);
          leader.resolve(result);
          absorbed.forEach((a) => {
            sequencerMetrics.intent('coalesced', a.kind);
            a.resolve(result);
          });
        });
        // B10: the committed ids wake the deferrals waiting on them (next cycle, in order)
        pendings.forEach(({ leader, absorbed }) => lanes.wake(settledIds([leader, ...absorbed]), 'landed'));
      } catch (err) {
        // E5 v1: batch-level rejection. The workers retry through the full existence-checking
        // path (upsert), so nothing is replayed blindly; the flush already refreshed whatever
        // did land (see elFlushSequencerWrites).
        logApp.error('[SEQUENCER] batch flush failed, rejecting the batch', { cause: err });
        pendings.forEach(({ leader, absorbed }) => {
          sequencerMetrics.intent('failed', leader.kind);
          leader.reject(err);
          absorbed.forEach((a) => {
            sequencerMetrics.intent('failed', a.kind);
            a.reject(err);
          });
          lanes.wake(settledIds([leader, ...absorbed]), 'failed');
        });
      }
    } finally {
      // defect 1: stopped first, so that no later step can leave it renewing the shares
      stopShareRenewal();
      // resolve-ahead intents are recovered FIRST (they were popped off the queue and must
      // never be lost), and BEFORE the evict/clear below so any stale warm entry for an
      // id this batch wrote is wiped right after the warm completed.
      if (aheadGrab) carried = await aheadGrab;
      if (lockReplans.length > 0) carried = [...lockReplans, ...carried];
      if (partialCarried.length > 0) carried = [...partialCarried, ...carried];
      setCurrentWriteBuffer(null);
      setCurrentBatchLock(null);
      if (writtenIds.length > 0) sequencerIdentityMap.evict(writtenIds, 'write');
      if (noopTargetIds.length > 0) sequencerIdentityMap.evict(noopTargetIds, 'write');
      sequencerIdentityMap.clearWritten(); // batch-local: the next batch re-reads its writes from ES
      // s10.3: absence and prefetches are only valid while this batch's lock is held
      sequencerIdentityMap.clearAbsent();
      dedupPrefetch.clear();
      dedupLockKeyOfSearch.clear();
      dedupStampsBefore.clear();
      evictRelationUpsertBases();
      basisVersions.clear();
      noopRecords.length = 0;
      noopTargetIds.length = 0;
      // step B2: stamped after the flush; here when the batch ended before it (a failure)
      await stampDedupKeys();
      // defect 1: the shared endpoints are released once the batch writes are refreshed (flush above)
      await releaseEndpointShares(shares)
        .catch((err) => logApp.warn('[SEQUENCER] relation endpoint shares not released, a merge waits for their expiry', { cause: err }));
      await lock.unlock();
    }
    // record the REAL assembly size (before the batchEwp-a diagnosis this recorded the
    // applied-group count, which hid a 200-intent assembly behind a mean of 2)
    sequencerMetrics.batchCommitted(batch.length);
    if (noopDiagOn()) {
      noopDiagBatches += 1;
      if (noopDiagBatches % NOOP_DIAG_EVERY === 0) logApp.info('[SEQUENCER] noop memo diag', { batches: noopDiagBatches, memoSize: noopMemo.size(), types: noopDiag.summary() });
    }
  }
};

const runPassthroughLoop = async () => {
  logApp.info('[SEQUENCER] pass-through loop started');
  loopReadyResolve();
  for (;;) {
    const intent = await queue.take();
    sequencerMetrics.queueWait((Date.now() - intent.arrivedAt) / 1000);
    const t0 = Date.now();
    try {
      const result = await intent.apply();
      sequencerMetrics.intent('applied', intent.kind);
      intent.resolve(result);
    } catch (err) {
      sequencerMetrics.intent('failed', intent.kind);
      intent.reject(err);
    }
    sequencerMetrics.phase('apply', (Date.now() - t0) / 1000);
  }
};

const ensureLoop = () => {
  if (loopStarted) return;
  loopStarted = true;
  const runner = SEQUENCER_CONFIG.mode === 'batch' ? runBatchLoop() : runPassthroughLoop();
  runner.catch((err) => {
    // The loop only awaits queue.take() and guarded work: reaching here is a bug. Fail open:
    // every later submit takes the direct path, ingestion continues without the sequencer.
    loopDead = true;
    logApp.error('[SEQUENCER] loop died, failing open to the direct path', { cause: err });
    // The intents already queued would wait forever for a loop that is gone (2026-09-24: 8
    // chunks never acked): they take the direct path too.
    for (let stranded = queue.tryPop(); stranded; stranded = queue.tryPop()) {
      const intent = stranded;
      sequencerMetrics.intent('bypassed', intent.kind);
      intent.apply().then((result) => intent.resolve(result), (applyErr) => intent.reject(applyErr));
    }
    loopReadyResolve();
  });
};

// Starts the loop now instead of at the first submitted intent, and resolves once it can take
// intents (see loopReady).
export const startSequencerLoop = (): Promise<void> => {
  ensureLoop();
  return loopReady;
};

interface SubmitArgs {
  kind: IntentKind;
  type: string;
  input: Record<string, any>;
  opts: Record<string, any>;
  candidateIds: string[];
  referencedIds?: string[];
  memberRefIds?: Set<string>;
  apply: (stripSink?: StrippedRef[], noopSink?: Map<string, object>, basisSink?: Map<string, object>) => Promise<any>;
}

// Called by the boundary (middleware.ts) AFTER isSequencerEligible returned true. The apply
// closure wraps the direct implementation with the re-entrancy-marked context.
export const submitIntent = async (context: AuthContext, user: AuthUser, args: SubmitArgs): Promise<any> => {
  if (loopDead) {
    sequencerMetrics.intent('bypassed', args.kind);
    return args.apply();
  }
  ensureLoop();
  const intent = buildIntent({ ...args, user, context });
  if (noopTagCapsOn() && isLikelyNoop(intent, noopMemo, noopMemoTypes, noopMemoKeys)) {
    intent.likelyNoop = true;
    sequencerMetrics.mapEvent('noop_tagged');
    // task 0050: settled before the queue when the memo confirms it (sequencer-noop-fast-lane.ts)
    if (SEQUENCER_CONFIG.noopFastLane && await fastLane().offer(intent)) {
      intentQueuedHook(context);
      return intent.promise;
    }
  }
  await queue.put(intent);
  if (intent.likelyNoop && noopFastLane) noopFastLane.queued(intent);
  intentQueuedHook(context);
  return intent.promise;
};
