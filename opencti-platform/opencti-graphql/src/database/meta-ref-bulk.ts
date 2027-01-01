// Redirects or removes the refs of a meta object (a label, for example) in bulk, inside Elasticsearch: no relation and
// no entity is loaded into the platform, so it holds for objects applied millions of times.
// Every write is silent: the caller publishes the event of the whole operation.
// Each step can run again after a stop and changes nothing the second time, so a stopped operation is resumed by
// running it again.
import conf, { logApp } from '../config/conf';
import { DatabaseError } from '../config/errors';
import { now } from '../utils/format';
import { buildRefRelationKey, buildRefRelationSearchKey, ID_INFERRED, ID_INTERNAL } from '../schema/general';
import { elDeleteInstances, elGetTask, elRawCount, elRawDeleteByQuery, elRawSearch, elRawUpdateByQuery, elRefreshIndices } from './engine';
import { READ_DATA_INDICES, READ_INDEX_INFERRED_RELATIONSHIPS, READ_INDEX_STIX_META_RELATIONSHIPS, waitInSec } from './utils';
import type { AuthContext } from '../types/user';
import type { BasicStoreBase } from '../types/store';
import { SYSTEM_USER } from '../utils/access';

// Documents written per second by each bulk request, so that the cluster stays usable while it runs
const REQUESTS_PER_SECOND = conf.get('app:meta_ref_bulk:requests_per_second') ?? 10000;
// A document changed while a bulk request runs is skipped (conflicts: proceed): the step runs again for it
const MAX_PASSES = 5;
const DUPLICATES_PAGE_SIZE = 1000;
const TARGET_DUPLICATES_PAGE_SIZE = 1000;
const TASK_POLL_SECONDS = 2;
const RELATION_INDICES = [READ_INDEX_STIX_META_RELATIONSHIPS, READ_INDEX_INFERRED_RELATIONSHIPS];

export interface BulkRefProgress {
  processed: number;
  expected: number;
}

interface BulkRefTarget {
  id: string;
  name: string;
}

// region queries
const connectionQuery = (role: string, ids: string[]) => ({
  nested: {
    path: 'connections',
    query: {
      bool: {
        filter: [
          { term: { 'connections.role.keyword': role } },
          { terms: { 'connections.internal_id.keyword': ids } },
        ],
      },
    },
  },
});

const relationsToQuery = (relationType: string, toIds: string[], fromIds?: string[]) => ({
  bool: {
    filter: [
      { term: { 'relationship_type.keyword': relationType } },
      connectionQuery(`${relationType}_to`, toIds),
      ...(fromIds ? [connectionQuery(`${relationType}_from`, fromIds)] : []),
    ],
  },
});

// Direct and inferred refs of an entity are stored in two fields
const refFields = (relationType: string) => [buildRefRelationKey(relationType, ID_INTERNAL), buildRefRelationKey(relationType, ID_INFERRED)];

const entitiesWithRefsQuery = (relationType: string, ids: string[]) => ({
  bool: {
    should: refFields(relationType).map((field) => ({ terms: { [`${field}.keyword`]: ids } })),
    minimum_should_match: 1,
  },
});
// endregion

// region engine tasks
// Runs a bulk request as an engine task and follows its progress, so that a long request neither times out nor runs blind
const runEngineTask = async (
  operation: (query: any) => Promise<any>,
  query: any,
  onProgress: (done: number) => Promise<void>,
) => {
  const { task } = await operation({
    ...query,
    slices: 'auto',
    conflicts: 'proceed',
    refresh: true,
    requests_per_second: REQUESTS_PER_SECOND,
    wait_for_completion: false,
  });
  let status = await elGetTask(task);
  while (!status.completed) {
    const { updated = 0, deleted = 0, noops = 0 } = status.task.status ?? {};
    await onProgress(updated + deleted + noops);
    await waitInSec(TASK_POLL_SECONDS);
    status = await elGetTask(task);
  }
  const failures = status.response?.failures ?? [];
  if (status.error || failures.length > 0) {
    throw DatabaseError('Bulk ref operation failed', { error: status.error, failures: failures.slice(0, 10) });
  }
  const { updated = 0, deleted = 0, noops = 0 } = status.response ?? {};
  await onProgress(updated + deleted + noops);
};
// endregion

// region steps
// A relation skipped because it changed meanwhile is deleted by the next attempt: one left behind would become a
// second relation to the target in step 2
const deleteSourceRelations = async (relationType: string, sourceId: string, entityIds: string[]) => {
  for (let attempt = 1; attempt <= MAX_PASSES; attempt += 1) {
    const response = await elRawDeleteByQuery({
      index: RELATION_INDICES,
      conflicts: 'proceed',
      refresh: attempt > 1,
      requests_per_second: REQUESTS_PER_SECOND,
      body: { query: relationsToQuery(relationType, [sourceId], entityIds) },
    });
    const failures = response?.failures ?? [];
    if (failures.length > 0) {
      throw DatabaseError('Bulk ref operation failed', { failures: failures.slice(0, 10) });
    }
    if (!response?.version_conflicts) {
      return;
    }
  }
  throw DatabaseError('Bulk ref duplicates kept changing, run it again', { relationType, sourceId });
};

// 1. An entity may carry several of the merged objects: it must keep a single ref. The ref to the target is kept when the
// entity has it, else the ref to the first source in the given order; the relations of the others are deleted.
// The entities themselves are not changed here, so the pages stay the same when the step runs again.
// Only the direct refs: an inferred one belongs to the rule engine, which rebuilds it, so it is not deleted ahead of
// the redirection. The duplicates a redirected inferred ref leaves are removed by removeDuplicateTargetRelations,
// which reads both stores.
const removeDuplicateRelations = async (context: AuthContext, relationType: string, sourceIds: string[], target: BulkRefTarget) => {
  const mergedIds = [target.id, ...sourceIds];
  const field = buildRefRelationSearchKey(relationType);
  let searchAfter: string[] | undefined;
  let hasMore = true;
  let deleted = false;
  while (hasMore) {
    const data = await elRawSearch(context, SYSTEM_USER, null, {
      index: READ_DATA_INDICES,
      _source: [buildRefRelationKey(relationType)],
      body: {
        size: DUPLICATES_PAGE_SIZE,
        sort: [{ 'internal_id.keyword': 'asc' }],
        ...(searchAfter ? { search_after: searchAfter } : {}),
        query: { bool: { should: mergedIds.map((id) => ({ term: { [field]: id } })), minimum_should_match: 2 } },
      },
    });
    const hits = data.hits?.hits ?? [];
    // Entities whose relation to a source must go, by source
    const toDelete = new Map<string, string[]>();
    hits.forEach((hit: any) => {
      const carried: string[] = hit._source[buildRefRelationKey(relationType)] ?? [];
      const kept = mergedIds.find((id) => carried.includes(id));
      sourceIds.filter((id) => id !== kept && carried.includes(id)).forEach((sourceId) => {
        const forSource = toDelete.get(sourceId);
        if (forSource) {
          forSource.push(hit._id);
        } else {
          toDelete.set(sourceId, [hit._id]);
        }
      });
    });
    for (const [sourceId, entityIds] of toDelete.entries()) {
      await deleteSourceRelations(relationType, sourceId, entityIds);
      deleted = true;
    }
    hasMore = hits.length === DUPLICATES_PAGE_SIZE;
    searchAfter = hasMore ? hits[hits.length - 1].sort : undefined;
  }
  if (deleted) {
    // Once for the whole step, since the next one reads the relations this one left
    await elRefreshIndices(RELATION_INDICES);
  }
};

// 2. Relations to a source now point to the target, or are deleted when the refs are removed
const RELATIONS_REDIRECT_SCRIPT = 'for (c in ctx._source.connections) { if (c.role == params.role && params.sources.contains(c.internal_id)) '
  + '{ c.internal_id = params.targetId; c.name = params.targetName; } }';
const redirectRelations = async (relationType: string, sourceIds: string[], target: BulkRefTarget | null, onProgress: (done: number) => Promise<void>) => {
  const query = relationsToQuery(relationType, sourceIds);
  if (target === null) {
    await runEngineTask(elRawDeleteByQuery, { index: RELATION_INDICES, body: { query } }, onProgress);
    return;
  }
  const script = {
    source: RELATIONS_REDIRECT_SCRIPT,
    params: { role: `${relationType}_to`, sources: sourceIds, targetId: target.id, targetName: target.name },
  };
  await runEngineTask(elRawUpdateByQuery, { index: RELATION_INDICES, body: { query, script } }, onProgress);
};

// 3. Entities: the source ids are replaced by the target id (or removed), with no duplicate. An entity that gains the
// target, or loses a ref, gets new dates, as when a ref is added or removed one by one. An entity that already carried
// the target only loses the duplicate and keeps its dates.
const ENTITIES_SCRIPT = 'def sources = new HashSet(params.sources); boolean touched = false; boolean gained = false; '
  + 'for (field in params.fields) { def current = ctx._source[field]; if (current == null) { continue; } '
  + 'boolean hasSource = false; for (id in current) { if (sources.contains(id)) { hasSource = true; break; } } '
  + 'if (!hasSource) { continue; } '
  + 'boolean hadTarget = params.targetId != null && current.contains(params.targetId); '
  + 'def seen = new LinkedHashSet(); for (id in current) { def next = sources.contains(id) ? params.targetId : id; if (next != null) { seen.add(next); } } '
  + 'ctx._source[field] = new ArrayList(seen); touched = true; if (!hadTarget) { gained = true; } } '
  + 'if (!touched) { ctx.op = \'noop\'; return; } '
  + 'if (gained) { for (date in params.dates) { if (date == \'refreshed_at\' || ctx._source.containsKey(date)) { ctx._source[date] = params.now; } } }';
const rewriteEntities = async (relationType: string, sourceIds: string[], target: BulkRefTarget | null, onProgress: (done: number) => Promise<void>) => {
  const script = {
    source: ENTITIES_SCRIPT,
    params: {
      fields: refFields(relationType),
      sources: sourceIds,
      targetId: target?.id ?? null,
      dates: ['updated_at', 'modified', 'refreshed_at'],
      now: now(),
    },
  };
  await runEngineTask(elRawUpdateByQuery, { index: READ_DATA_INDICES, body: { query: entitiesWithRefsQuery(relationType, sourceIds), script } }, onProgress);
};

// 4. An entity that gets the target while its relation to a source is redirected ends with two relations to the target,
// and a single ref. Rare: the relations to the target are counted against the entities that carry it, and searched only
// when there are more.
const fromIdOf = (relationType: string, hit: any): string | undefined => {
  return (hit._source.connections ?? []).find((c: any) => c.role === `${relationType}_from`)?.internal_id;
};
const deleteExtraRelationsFrom = async (context: AuthContext, index: string, relationType: string, target: BulkRefTarget, fromIds: string[]) => {
  const seen = new Set<string>();
  const extras: BasicStoreBase[] = [];
  let searchAfter: string[] | undefined;
  let hasMore = true;
  while (hasMore) {
    const data = await elRawSearch(context, SYSTEM_USER, null, {
      index,
      _source: ['internal_id', 'connections'],
      body: {
        size: TARGET_DUPLICATES_PAGE_SIZE,
        sort: [{ 'internal_id.keyword': 'asc' }],
        ...(searchAfter ? { search_after: searchAfter } : {}),
        query: relationsToQuery(relationType, [target.id], fromIds),
      },
    });
    const hits = data.hits?.hits ?? [];
    hits.forEach((hit: any) => {
      const fromId = fromIdOf(relationType, hit);
      if (fromId && seen.has(fromId)) {
        extras.push({ _index: hit._index, _id: hit._id, internal_id: hit._source.internal_id } as BasicStoreBase);
      } else if (fromId) {
        seen.add(fromId);
      }
    });
    hasMore = hits.length === TARGET_DUPLICATES_PAGE_SIZE;
    searchAfter = hasMore ? hits[hits.length - 1].sort : undefined;
  }
  await elDeleteInstances(context, extras);
  return extras.length;
};
const removeDuplicateTargetRelations = async (context: AuthContext, relationType: string, target: BulkRefTarget) => {
  const stores = [
    { index: READ_INDEX_STIX_META_RELATIONSHIPS, field: buildRefRelationKey(relationType, ID_INTERNAL) },
    { index: READ_INDEX_INFERRED_RELATIONSHIPS, field: buildRefRelationKey(relationType, ID_INFERRED) },
  ];
  for (const { index, field } of stores) {
    const relationsCount = await elRawCount({ index, body: { query: relationsToQuery(relationType, [target.id]) } }, { failOnShardFailures: true });
    const entitiesCount = await elRawCount({ index: READ_DATA_INDICES, body: { query: { term: { [`${field}.keyword`]: target.id } } } }, { failOnShardFailures: true });
    if (relationsCount > entitiesCount) {
      let deleted = 0;
      let after: Record<string, string> | undefined;
      let hasMore = true;
      while (hasMore) {
        const data = await elRawSearch(context, SYSTEM_USER, null, {
          index,
          size: 0,
          body: {
            query: relationsToQuery(relationType, [target.id]),
            aggs: {
              connections: {
                nested: { path: 'connections' },
                aggs: {
                  from: {
                    filter: { term: { 'connections.role.keyword': `${relationType}_from` } },
                    aggs: {
                      ids: {
                        composite: {
                          size: TARGET_DUPLICATES_PAGE_SIZE,
                          sources: [{ id: { terms: { field: 'connections.internal_id.keyword' } } }],
                          ...(after ? { after } : {}),
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        });
        const ids = data.aggregations?.connections?.from?.ids;
        const buckets = ids?.buckets ?? [];
        const duplicated = buckets.filter((bucket: any) => bucket.doc_count > 1).map((bucket: any) => bucket.key.id);
        if (duplicated.length > 0) {
          deleted += await deleteExtraRelationsFrom(context, index, relationType, target, duplicated);
        }
        after = ids?.after_key;
        hasMore = buckets.length === TARGET_DUPLICATES_PAGE_SIZE && !!after;
      }
      logApp.info('[OPENCTI] Bulk ref duplicates to the target removed', { relationType, targetId: target.id, index, relationsCount, entitiesCount, deleted });
    }
  }
};
// endregion

// A shard that fails must fail the count: a partial count could let a label be deleted while refs still point to it
const STRICT_COUNT = { failOnShardFailures: true };
export const countRelationsTo = (relationType: string, ids: string[]) => {
  return elRawCount({ index: RELATION_INDICES, body: { query: relationsToQuery(relationType, ids) } }, STRICT_COUNT);
};
export const countEntitiesWithRefs = (relationType: string, ids: string[]) => {
  return elRawCount({ index: READ_DATA_INDICES, body: { query: entitiesWithRefsQuery(relationType, ids) } }, STRICT_COUNT);
};

// Redirects every ref of relationType that points to a source to the target, or removes them when target is null.
// Progress counts the relations then the entities to change; the expected number is counted at each pass.
export const redirectRefsInBulk = async (
  context: AuthContext,
  relationType: string,
  sourceIds: string[],
  target: BulkRefTarget | null,
  onProgress: (progress: BulkRefProgress) => Promise<void> = async () => {},
  signal?: AbortSignal,
) => {
  if (target && sourceIds.includes(target.id)) {
    throw DatabaseError('The target of a bulk ref operation cannot be one of its sources', { sourceIds, targetId: target.id });
  }
  // The caller's lock can be lost while a pass runs: the steps report their progress often, so the writes stop there
  // rather than at the end of an operation that takes tens of minutes.
  const progress = async (bulkProgress: BulkRefProgress) => {
    signal?.throwIfAborted();
    await onProgress(bulkProgress);
  };
  for (let pass = 1; pass <= MAX_PASSES; pass += 1) {
    signal?.throwIfAborted();
    const relationsCount = await countRelationsTo(relationType, sourceIds);
    const entitiesCount = await countEntitiesWithRefs(relationType, sourceIds);
    if (relationsCount === 0 && entitiesCount === 0) {
      if (target) {
        await removeDuplicateTargetRelations(context, relationType, target);
      }
      return;
    }
    logApp.info('[OPENCTI] Bulk ref operation', { relationType, sourceIds, targetId: target?.id ?? null, pass, relationsCount, entitiesCount });
    const expected = relationsCount + entitiesCount;
    await progress({ processed: 0, expected });
    if (target) {
      await removeDuplicateRelations(context, relationType, sourceIds, target);
    }
    await redirectRelations(relationType, sourceIds, target, (done) => progress({ processed: Math.min(done, relationsCount), expected }));
    await rewriteEntities(relationType, sourceIds, target, (done) => progress({ processed: relationsCount + Math.min(done, entitiesCount), expected }));
    // The duplicates deleted in step 1 are not counted by step 2: the pass is complete anyway
    await progress({ processed: expected, expected });
  }
  // The last pass can be the one that moves the last ref: it leaves the loop here, not through the check at its start,
  // so the duplicates it created are removed here as well.
  const relationsLeft = await countRelationsTo(relationType, sourceIds);
  const entitiesLeft = await countEntitiesWithRefs(relationType, sourceIds);
  if (relationsLeft > 0 || entitiesLeft > 0) {
    throw DatabaseError('Bulk ref operation left refs behind, run it again', { relationType, sourceIds, relationsLeft, entitiesLeft });
  }
  if (target) {
    await removeDuplicateTargetRelations(context, relationType, target);
  }
};
