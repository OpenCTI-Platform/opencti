// POC ingestion sequencer (plan 0009, Stage A). Configuration knobs only: nothing is wired
// into the write path at this stage. With app:ingestion_sequencer:enabled=false (the default)
// the platform behaves exactly as its base commit, which provides the control run on the same
// build. Knob semantics: plan 0009 §2.6 (the size caps are safety bounds sitting above the
// structural ceiling = offered worker concurrency; the gather window only matters at mid-load).
import { hostname } from 'node:os';
import conf, { booleanConf, logApp } from '../../config/conf';

export type SequencerMode = 'passthrough' | 'batch';

export interface SequencerConfig {
  enabled: boolean;
  mode: SequencerMode;
  maxBatchSize: number;
  maxBatchBytes: number;
  gatherWindowMs: number;
  parkDeadlineMs: number;
  queueMaxIntents: number;
  queueMaxBytes: number;
  identityMapSize: number;
  identityMapTtlS: number;
  coalesce: boolean;
  // task 0050: a same-target intent chains behind a creation of the batch, every chain head handing its with-refs basis
  // to the next step, and an upsert whose basis would miss the batch writes is refused (needs the written index)
  chainCreations: boolean;
  coalesceUpdateEvents: boolean;
  // A batch's stream events pushed in one Redis pipeline instead of one XADD awaited per event
  pipelineEvents: boolean;
  bundleIntake: boolean;
  parkSoftRefs: boolean;
  // s9.12.3 strip-and-reconcile, aggressive variant: unresolved OPTIONAL refs never reject
  // the write (no reject-twice-then-silent-drop): the edge is recorded as a pending ref and
  // re-asserted when the target lands. Design: work-kb note opencti-strip-and-reconcile-design.
  stripReconcile: boolean;
  // Rung 5 increment 1: warm the NEXT batch's identity-map entries (elFindByIds + diff
  // basis) while the CURRENT batch awaits its commit bulk. The loop is wall-saturated but
  // await-bound (~97% wall, ~65% CPU measured 2026-09-10): the commit await is free time.
  // Warm-up only: per-batch state (absence cache, dedup prefetch) is NOT computed ahead,
  // and the end-of-batch evict/clear still runs after the warm, wiping anything stale.
  resolveAhead: boolean;
  applyConcurrency: number;
  preresolveIdsPerSearch: number;
  dedupPrefetchConcurrency: number;
  dedupPrefetchMsearch: boolean;
  dedupPrefetchMsearchSize: number;
  writtenIndex: boolean;
  // task 0040: entity upserts that changed nothing are kept in the identity map (not evicted as
  // writes) and memoized, a later identical one settles at the batch start (sequencer-noop-memo.ts)
  noopMemo: boolean;
  noopMemoSize: number;
  // task 0040 no-op tag (with noop_memo): an intent whose memo entry exists when it is queued takes no slot in the
  // cycle drain and counts 1 / noop_tag_ceiling_ratio in the release set point; a cycle holds at most
  // noop_tag_ceiling_ratio x max_batch_size intents (default 5: ratio sweep 5 / 10 / 20, same tail gain, cost up with it)
  noopTagCaps: boolean;
  noopTagCeilingRatio: number;
  // task 0050 (with noop_tag_caps): a likely no-op is checked against the memo before it is queued, in groups of at
  // most noop_fast_lane_group, and settled there (sequencer-noop-fast-lane.ts); a miss is queued as before
  noopFastLane: boolean;
  noopFastLaneGroup: number;
  // task 0050: a result the memo settled is left out of notify on a creation topic (sequencer-unchanged.ts): no live
  // update nor cache refresh for a document that did not change
  noopSkipNotify: boolean;
  // task 0040 append buffer (work-kb opencti-denormalization-append-buffer-design): the "to" side appends of these
  // relationship types are kept in Redis at batch commit and written once per flush period per document
  denormBuffer: boolean;
  denormBufferRelations: string[];
  denormFlushPeriodMs: number;
  denormFlushTargetMaxIds: number;
  denormBufferMaxIds: number;
  pendingRefExpiryS: number;
  // s9.8.2 bounded member wait: plan passes spent waiting for a declared in-bundle member
  // before the ref is declared dead. With strip_reconcile on, a dead strip is recorded and
  // reconciled (verdict 31 fix): the limit is a latency knob, not a data-loss knob; 0 =
  // strip-and-record immediately, no member parking at all.
  memberWaitLimit: number;
  deferredWaitTtlMs: number;
  deferredWaitMaxExpiries: number;
  deferredReadmitRatio: number;
  origin: string;
  // task 0040 multi-platform, step 1: every platform runs its own intake and loop (no election);
  // what a batch checked before its lock is read again under it, retention records are owned per
  // node (KB opencti-sequencer-multi-platform-scaling)
  multiWriter: boolean;
  // The node owning the retention records it writes: stable across restarts (app:node_identifier),
  // the host name otherwise
  nodeId: string;
  // task 0040 multi-platform diagnosis (POC only): which keys a contended batch lock waited for, where
  // the producer of a member declared dead was, what the dead-strip retention did with its records
  contentionDiag: boolean;
  // task 0040: delay between two batch lock attempts, 0 = app:concurrency:retry_delay; the attempt
  // count is scaled to keep the same total wait budget
  batchLockRetryDelayMs: number;
  // task 0040 step B2 (multi_writer): the relation dedup searches run before the batch lock; under it
  // only those whose relation-dedup key another platform stamped since are searched again
  dedupBeforeLock: boolean;
  // task 0040 (multi_writer): a refused batch lock carries the groups whose own keys another platform
  // holds to the next batch and locks the rest (splitPlanOnHeldKeys) instead of waiting for all of it
  partialAcquire: boolean;
}

// task 0040: a numeric knob that is empty or does not parse falls back to its default (NaN would starve the drain or
// spin the flush timer, an empty environment variable would read 0), then is held at its minimum
export const numberConf = (key: string, defaultValue: number, min: number): number => {
  const raw = conf.get(key);
  const value = raw === undefined || raw === null || String(raw).trim() === '' ? defaultValue : Number(raw);
  return Math.max(min, Number.isFinite(value) ? value : defaultValue);
};

export const readConfig = (): SequencerConfig => {
  const mode = conf.get('app:ingestion_sequencer:mode') ?? 'passthrough';
  if (mode !== 'passthrough' && mode !== 'batch') {
    throw new Error(`Invalid app:ingestion_sequencer:mode "${mode}" (expected passthrough | batch)`);
  }
  const writtenIndex = booleanConf('app:ingestion_sequencer:identity_map_written_index', true);
  // On by default (task 0050, measured: same estate and write window as without it): it closes the stale-basis gap of
  // the default path (middleware refuseStaleBasisInBatch). The next step reads the head's basis through the written
  // index, which keeps it until the commit: without the index it is off
  const chainCreationsAsked = booleanConf('app:ingestion_sequencer:chain_creations', true);
  const chainCreations = chainCreationsAsked && writtenIndex;
  if (chainCreationsAsked && !writtenIndex) {
    logApp.warn('[SEQUENCER] app:ingestion_sequencer:chain_creations is off: it needs app:ingestion_sequencer:identity_map_written_index');
  }
  return {
    enabled: booleanConf('app:ingestion_sequencer:enabled', false),
    mode,
    // 600 (was 200, then 400 on the bench): the batch cap is the depth lever of the chunk path;
    // b400 read +10% over b200 on the full mix (2026-09-24), b600 neutral vs b400 on mix140k
    // (ladders of 2026-09-25: admission limits the batch at ~340 before the cap does).
    maxBatchSize: Number(conf.get('app:ingestion_sequencer:max_batch_size') ?? 600),
    maxBatchBytes: Number(conf.get('app:ingestion_sequencer:max_batch_bytes') ?? 8388608),
    gatherWindowMs: Number(conf.get('app:ingestion_sequencer:gather_window_ms') ?? 0),
    parkDeadlineMs: Number(conf.get('app:ingestion_sequencer:park_deadline_ms') ?? 5000),
    // 40000 / 256 MiB (was 2000, then 10000 / 64 MiB): a safety bound must sit well above any
    // offered concurrency; 2000 was hit twice (w16/P=6 HTTP, chunk prefetch 48) and 10000 on
    // every b400 anchor of the 2026-09-25 ladders (queue max 9,999), each time throttling the
    // loop instead of protecting anything. Memory is guarded by queue_max_bytes.
    queueMaxIntents: Number(conf.get('app:ingestion_sequencer:queue_max_intents') ?? 40000),
    queueMaxBytes: Number(conf.get('app:ingestion_sequencer:queue_max_bytes') ?? 268435456),
    identityMapSize: Number(conf.get('app:ingestion_sequencer:identity_map_size') ?? 200000),
    identityMapTtlS: Number(conf.get('app:ingestion_sequencer:identity_map_ttl_s') ?? 600),
    // Off: no intent is absorbed by a same-target leader, each one chains or defers and the upsert itself finds the
    // no-ops (task 0050, measurement of dropping coalescing)
    coalesce: booleanConf('app:ingestion_sequencer:coalesce', true),
    chainCreations,
    coalesceUpdateEvents: booleanConf('app:ingestion_sequencer:coalesce_update_events', true),
    // Default on since 2026-11-10: -28 s of events phase, +3% throughput on mix285k (task 0040)
    pipelineEvents: booleanConf('app:ingestion_sequencer:pipeline_events', true),
    // P3 (plan 0009 part 9): push whole bundles to the worker (bundle_inline marker), which
    // imports them in place by nb_deps levels; batch depth then comes from the payload.
    bundleIntake: booleanConf('app:ingestion_sequencer:bundle_intake', false),
    // D2 v3 soft-ref parking, off by default: measured to deadlock against a bounded
    // prefetch window (plan 0009 §8.8); default = v2 (hard endpoint deps only).
    parkSoftRefs: booleanConf('app:ingestion_sequencer:park_soft_refs', false),
    stripReconcile: booleanConf('app:ingestion_sequencer:strip_reconcile', false),
    // Default on since 2026-11-10: +4.9% on mix285k once the loop's CPU was cut (falsified in 2026-09 with workers)
    resolveAhead: booleanConf('app:ingestion_sequencer:resolve_ahead', true),
    // rung 5 (2026-09-21): concurrent apply of independent groups within a batch, level by
    // level on the plan's dependsOn edges; 1 = the sequential path measured through the study.
    // Default 8 since 2026-09-25 (the operating point of every run since 2026-09-21; 16 stalled
    // once and buys nothing with the platform's single core saturated).
    applyConcurrency: Math.max(1, Math.floor(Number(conf.get('app:ingestion_sequencer:apply_concurrency') ?? 8))),
    // bounded search packets (2026-09-25): the batch pre-resolution (and resolve-ahead) resolves
    // its missing ids and loads its upsert targets N ids per search, one search at a time;
    // 0 = one call for the whole batch (elFindByIds' own grouping), the behaviour measured so far
    preresolveIdsPerSearch: Math.max(0, Math.floor(Number(conf.get('app:ingestion_sequencer:preresolve_ids_per_search') ?? 0))),
    // concurrent relation dedup prefetch searches per batch (was a constant 8)
    dedupPrefetchConcurrency: Math.max(1, Math.floor(Number(conf.get('app:ingestion_sequencer:dedup_prefetch_concurrency') ?? 8))),
    // msearch form of the dedup prefetch (2026-09-25): packets of N queries per engine round
    // trip, dedup_prefetch_concurrency of them run at once engine-side; off = one search each
    dedupPrefetchMsearch: booleanConf('app:ingestion_sequencer:dedup_prefetch_msearch', false),
    dedupPrefetchMsearchSize: Math.max(1, Math.floor(Number(conf.get('app:ingestion_sequencer:dedup_prefetch_msearch_size') ?? 200))),
    // written index (2026-09-21): the running batch's own writes are served first and kept
    // through mid-batch invalidations until commit (in-batch read-your-writes). Off through the
    // study's measurements (neutral then); ON since 2026-09-24 with the single wave per chunk,
    // where producers and consumers share a batch: it closed 60% of the soft refs stripped at
    // apply on MITRE (207 to 87) and brought the run from 295 to 353 obj/s (legacy wave 391).
    writtenIndex,
    // Off until measured (task 0040)
    noopMemo: booleanConf('app:ingestion_sequencer:noop_memo', false),
    noopMemoSize: Math.max(1, Math.floor(Number(conf.get('app:ingestion_sequencer:noop_memo_size') ?? 50000))),
    // Off until measured (task 0040): a misp object carries ~195 external references ending as memo hits, so a
    // 600-intent cap held ~3 objects and each batch rewrote the same ~90 big reference documents
    noopTagCaps: booleanConf('app:ingestion_sequencer:noop_tag_caps', false),
    noopTagCeilingRatio: numberConf('app:ingestion_sequencer:noop_tag_ceiling_ratio', 5, 1),
    // Off: experimental, a no-op may settle ahead of an earlier writer of its target (sequencer-noop-fast-lane.ts)
    noopFastLane: booleanConf('app:ingestion_sequencer:noop_fast_lane', false),
    noopFastLaneGroup: numberConf('app:ingestion_sequencer:noop_fast_lane_group', 3000, 1),
    // Off: fewer live update events, a choice to measure first (task 0050)
    noopSkipNotify: booleanConf('app:ingestion_sequencer:noop_skip_notify', false),
    // On (task 0040 misp A/B 2026-11-21: drained at 1,167 s vs cut off at 1,800 s, meta index rewrites -90%): a misp
    // reference collects 26k citing ids, each append re-indexed its 1 MB document; the references panel of a new
    // object lags by up to 1.5 x the flush period (due at the period, checked every half period; user decision 2026-11-20)
    denormBuffer: booleanConf('app:ingestion_sequencer:denorm_buffer', true),
    denormBufferRelations: String(conf.get('app:ingestion_sequencer:denorm_buffer_relations') ?? 'external-reference')
      .split(',').map((relation) => relation.trim()).filter((relation) => relation.length > 0),
    denormFlushPeriodMs: numberConf('app:ingestion_sequencer:denorm_flush_period_ms', 15000, 100),
    denormFlushTargetMaxIds: numberConf('app:ingestion_sequencer:denorm_flush_target_max_ids', 5000, 1),
    denormBufferMaxIds: numberConf('app:ingestion_sequencer:denorm_buffer_max_ids', 1000000, 1),
    pendingRefExpiryS: Number(conf.get('app:ingestion_sequencer:pending_ref_expiry_s') ?? 604800),
    memberWaitLimit: Number(conf.get('app:ingestion_sequencer:member_wait_limit') ?? 2),
    // B10 (2026-09-16): a deferral waiting on a queued producer is re-admitted when the
    // producer lands or fails; the TTL bounds a missed wake (30 s >> the deepest queue wait
    // measured, 7 s at prefetch 512), and after max expiries the intent applies as-is.
    deferredWaitTtlMs: Number(conf.get('app:ingestion_sequencer:deferred_wait_ttl_ms') ?? 30000),
    deferredWaitMaxExpiries: Number(conf.get('app:ingestion_sequencer:deferred_wait_max_expiries') ?? 3),
    // share of the batch cap that lane re-admissions may take per cycle (the rest is kept
    // for the queue drain); the queue also gets at least this share of the cap every cycle
    deferredReadmitRatio: Number(conf.get('app:ingestion_sequencer:deferred_readmit_ratio') ?? 0.5),
    origin: conf.get('app:ingestion_sequencer:origin') ?? 'worker',
    multiWriter: booleanConf('app:ingestion_sequencer:multi_writer', false),
    nodeId: conf.get('app:node_identifier') || hostname(),
    contentionDiag: booleanConf('app:ingestion_sequencer:contention_diag', false),
    batchLockRetryDelayMs: Math.max(0, Math.floor(Number(conf.get('app:ingestion_sequencer:batch_lock_retry_delay_ms') ?? 0))),
    dedupBeforeLock: booleanConf('app:ingestion_sequencer:dedup_before_lock', false),
    partialAcquire: booleanConf('app:ingestion_sequencer:partial_acquire', false),
  };
};

export const SEQUENCER_CONFIG: SequencerConfig = readConfig();

export const isSequencerEnabled = () => SEQUENCER_CONFIG.enabled;

if (SEQUENCER_CONFIG.enabled) {
  logApp.info('[SEQUENCER] Ingestion sequencer enabled', { ...SEQUENCER_CONFIG });
}
