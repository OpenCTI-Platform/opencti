import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, buildStandardUser, testContext, USER_EDITOR } from '../../../utils/testQuery';
import { queryAsAdmin, queryAsAdminWithSuccess, queryAsUserIsExpectedForbidden } from '../../../utils/testQueryHelper';
import { addLabel, labelDelete, labelEditField } from '../../../../src/domain/label';
import { createEntity, createRelation, deleteElementById, mergeEntities, storeLoadByIdsWithRefs, storeLoadByIdWithRefs } from '../../../../src/database/middleware';
import { deleteTask } from '../../../../src/domain/backgroundTask';
import { wait } from '../../../../src/database/utils';
import { lockResources } from '../../../../src/lock/master-lock';
import conf, { ENABLED_FEATURE_FLAGS } from '../../../../src/config/conf';
import { executeLabelMerge, labelMergePreview, mergeAsLabelMerge, mergeLabels } from '../../../../src/modules/label/label-merge';
import { ENTITY_TYPE_MALWARE } from '../../../../src/schema/stixDomainObject';
import { internalLoadById, storeLoadById } from '../../../../src/database/middleware-loader';
import { elDeleteElements, elDeleteInstances, elRawGet, elReplace } from '../../../../src/database/engine';
import { getClientBase, redisAddDeletions, redisGetLabelMergePendingEvent, redisSetLabelMergePendingEvent } from '../../../../src/database/redis';
import { buildMergeEvent, LIVE_STREAM_NAME } from '../../../../src/database/stream/stream-utils';
import { redirectRefsInBulk } from '../../../../src/database/meta-ref-bulk';
import { stixObjectMerge } from '../../../../src/domain/stix';
import { buildRefRelationKey } from '../../../../src/schema/general';
import { RELATION_OBJECT_LABEL } from '../../../../src/schema/stixRefRelationship';
import { ENTITY_TYPE_BACKGROUND_TASK } from '../../../../src/schema/internalObject';
import type { BasicStoreEntity, StoreObject } from '../../../../src/types/store';
import type { BasicStoreEntityLabel } from '../../../../src/modules/label/label-types';

const PREVIEW_QUERY = gql`
  query LabelMergePreview($ids: [ID!]!) {
    labelMergePreview(ids: $ids) {
      target { label { id value } entitiesCount }
      sources { label { id value } entitiesCount }
      relabelledCount
    }
  }
`;
const MERGE_MUTATION = gql`
  mutation LabelsMerge($ids: [ID!]!) {
    labelsMerge(ids: $ids) { id }
  }
`;

// Holds the task manager's lock, so that a merge task stays pending while the test looks at it
const withTaskManagerPaused = async (fn: () => Promise<void>) => {
  const lock = await lockResources([conf.get('task_scheduler:lock_key')]);
  try {
    await fn();
  } finally {
    await lock.unlock();
  }
};

// The merge events published on the live stream for a kept label, the latest first
const mergeEventsOf = async (keptStandardId: string) => {
  const entries = await getClientBase().xrevrange(LIVE_STREAM_NAME, '+', '-', 'COUNT', 500);
  return entries
    // Each field of a stream entry is stored as JSON
    .map(([, fields]) => {
      const event: Record<string, any> = {};
      for (let index = 0; index < fields.length; index += 2) {
        event[fields[index]] = JSON.parse(fields[index + 1]);
      }
      return event;
    })
    .filter((event) => event.type === 'merge' && event.data?.id === keptStandardId);
};

describe('Label merge: preview and request', () => {
  const suffix = Date.now();
  let most: BasicStoreEntityLabel;
  let tieOld: BasicStoreEntityLabel;
  let tieNew: BasicStoreEntityLabel;
  let unused: BasicStoreEntityLabel;
  const malwares: BasicStoreEntity[] = [];

  beforeAll(async () => {
    most = await addLabel(testContext, ADMIN_USER, { value: `merge-most-${suffix}` });
    await wait(5);
    tieOld = await addLabel(testContext, ADMIN_USER, { value: `merge-tie-old-${suffix}` });
    await wait(5);
    tieNew = await addLabel(testContext, ADMIN_USER, { value: `merge-tie-new-${suffix}` });
    await wait(5);
    unused = await addLabel(testContext, ADMIN_USER, { value: `merge-unused-${suffix}` });
    // most: 3 entities, tieOld: 2, tieNew: 2. Two entities carry a tie label without "most".
    const labelSets = [
      [most.id],
      [most.id, tieOld.id],
      [most.id, tieNew.id],
      [tieOld.id],
      [tieNew.id],
    ];
    for (let index = 0; index < labelSets.length; index += 1) {
      const malware = await createEntity(testContext, ADMIN_USER, { name: `Label merge ${suffix} ${index}`, objectLabel: labelSets[index] }, ENTITY_TYPE_MALWARE);
      malwares.push(malware as BasicStoreEntity);
    }
  });

  afterAll(async () => {
    for (const malware of malwares) {
      await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
    }
    for (const label of [most, tieOld, tieNew, unused]) {
      await labelDelete(testContext, ADMIN_USER, label.id);
    }
  });

  it('keeps the most used label, ranks the merged ones the same way and counts the entities to re-label', async () => {
    const preview = await labelMergePreview(testContext, ADMIN_USER, [tieNew.id, most.id, tieOld.id]);
    expect(preview.target.label.internal_id).toBe(most.internal_id);
    expect(preview.target.entitiesCount).toBe(3);
    expect(preview.sources.map((usage) => [usage.label.internal_id, usage.entitiesCount])).toEqual([[tieOld.internal_id, 2], [tieNew.internal_id, 2]]);
    // The entities that carry a tie label and not "most": the ones that already carry "most" only lose the duplicate
    expect(preview.relabelledCount).toBe(2);
  });

  it('keeps the oldest label on a tie, whatever the order of the request', async () => {
    const preview = await labelMergePreview(testContext, ADMIN_USER, [tieNew.id, tieOld.id]);
    expect(preview.target.label.internal_id).toBe(tieOld.internal_id);
    expect(preview.relabelledCount).toBe(2);
    const reversed = await labelMergePreview(testContext, ADMIN_USER, [tieOld.id, tieNew.id]);
    expect(reversed.target.label.internal_id).toBe(tieOld.internal_id);
  });

  it('counts a label applied nowhere as 0', async () => {
    const preview = await labelMergePreview(testContext, ADMIN_USER, [unused.id, most.id]);
    expect(preview.target.label.internal_id).toBe(most.internal_id);
    expect(preview.sources).toEqual([expect.objectContaining({ entitiesCount: 0 })]);
    expect(preview.relabelledCount).toBe(0);
  });

  it('merges 2 to 5 existing labels', async () => {
    await expect(labelMergePreview(testContext, ADMIN_USER, [most.id])).rejects.toThrowError('A merge takes 2 to 5 labels');
    await expect(labelMergePreview(testContext, ADMIN_USER, [most.id, most.id])).rejects.toThrowError('A merge takes 2 to 5 labels');
    await expect(labelMergePreview(testContext, ADMIN_USER, [most.id, malwares[0].id])).rejects.toThrowError('Cannot find all the labels to merge');
  });

  it('creates one merge task that keeps the most used label, and refuses a second merge while it runs', async () => {
    await withTaskManagerPaused(async () => {
      const task: any = await mergeLabels(testContext, ADMIN_USER, [tieOld.id, most.id]);
      try {
        expect(task).toMatchObject({ type: 'LIST', scope: 'SETTINGS', task_ids: [most.internal_id] });
        expect(task.actions).toEqual([{ type: 'LABEL_MERGE', context: { values: [tieOld.internal_id] } }]);
        // One label merge at a time on the platform, even on other labels
        await expect(mergeLabels(testContext, ADMIN_USER, [tieNew.id, unused.id])).rejects.toThrowError('A merge is in progress');
      } finally {
        await deleteTask(testContext, ADMIN_USER, task.id);
      }
    });
  });

  it('is refused to a user who can merge knowledge but cannot manage labels', async () => {
    await expect(mergeLabels(testContext, buildStandardUser([]), [tieOld.id, most.id])).rejects.toThrowError();
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: PREVIEW_QUERY, variables: { ids: [tieOld.id, most.id] } });
    await queryAsUserIsExpectedForbidden(USER_EDITOR, { query: MERGE_MUTATION, variables: { ids: [tieOld.id, most.id] } });
  });

  it('is refused by the generic task mutations', async () => {
    const { errors } = await queryAsAdmin({
      query: gql`
        mutation ListTaskAdd($input: ListTaskAddInput!) {
          listTaskAdd(input: $input) { id }
        }
      `,
      variables: { input: { ids: [most.id], actions: [{ type: 'LABEL_MERGE', context: { values: [tieOld.id] } }], scope: 'SETTINGS' } },
    });
    expect(errors?.[0]?.message).toBe('A label merge is requested with the labelsMerge mutation');
  });

  it('is refused when the feature is disabled', async () => {
    const enabledFlags = ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
    try {
      await expect(labelMergePreview(testContext, ADMIN_USER, [tieOld.id, most.id])).rejects.toThrowError('Feature is disabled');
      await expect(mergeLabels(testContext, ADMIN_USER, [tieOld.id, most.id])).rejects.toThrowError('Feature is disabled');
    } finally {
      ENABLED_FEATURE_FLAGS.push(...enabledFlags);
    }
  });
});

describe('Label merge: execution', () => {
  const suffix = Date.now();
  const labels: Record<string, BasicStoreEntityLabel> = {};
  const malwares: Record<string, BasicStoreEntity> = {};
  const taskIds: string[] = [];

  const labelsOf = async (entity: BasicStoreEntity): Promise<string[]> => {
    const raw = await elRawGet({ index: entity._index, id: entity.internal_id });
    return raw._source[buildRefRelationKey(RELATION_OBJECT_LABEL)] ?? [];
  };
  const waitForTaskCompleted = async (taskId: string) => {
    for (let attempt = 0; attempt < 120; attempt += 1) {
      const task: any = await storeLoadById(testContext, ADMIN_USER, taskId, ENTITY_TYPE_BACKGROUND_TASK);
      if (task?.completed) {
        return task;
      }
      await wait(500);
    }
    throw new Error(`Task ${taskId} not completed in time`);
  };

  beforeAll(async () => {
    for (const name of ['kept', 'mergedA', 'mergedB', 'genericKept', 'genericMerged']) {
      labels[name] = await addLabel(testContext, ADMIN_USER, { value: `merge-run-${name}-${suffix}` });
    }
    const { kept, mergedA, mergedB, genericKept, genericMerged } = labels;
    // kept: 3 entities, mergedA: 2, mergedB: 1, so the merge keeps "kept"
    const labelSets: Record<string, string[]> = {
      onKept: [kept.id],
      onKeptAndA: [kept.id, mergedA.id],
      onKeptAndB: [kept.id, mergedB.id],
      onA: [mergedA.id],
      onGenericMerged: [genericMerged.id],
      onGenericKept: [genericKept.id],
    };
    for (const [key, objectLabel] of Object.entries(labelSets)) {
      malwares[key] = await createEntity(testContext, ADMIN_USER, { name: `Label merge run ${key} ${suffix}`, objectLabel }, ENTITY_TYPE_MALWARE) as BasicStoreEntity;
    }
  });

  afterAll(async () => {
    for (const taskId of taskIds) {
      await deleteTask(testContext, ADMIN_USER, taskId);
    }
    for (const malware of Object.values(malwares)) {
      await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
    }
    for (const label of Object.values(labels)) {
      if (await internalLoadById(testContext, ADMIN_USER, label.internal_id)) {
        await labelDelete(testContext, ADMIN_USER, label.id);
      }
    }
  });

  it('merges through its task: every entity carries the kept label, the merged ones are deleted and their ids lead to it', async () => {
    const { kept, mergedA, mergedB } = labels;
    const task: any = await mergeLabels(testContext, ADMIN_USER, [mergedB.id, kept.id, mergedA.id]);
    taskIds.push(task.id);
    expect(task.task_ids).toEqual([kept.internal_id]);
    const completed = await waitForTaskCompleted(task.id);
    expect(completed.task_processed_number).toBe(completed.task_expected_number);
    for (const key of ['onKept', 'onKeptAndA', 'onKeptAndB', 'onA']) {
      expect(await labelsOf(malwares[key])).toEqual([kept.internal_id]);
    }
    expect(await internalLoadById(testContext, ADMIN_USER, mergedA.internal_id)).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, mergedB.internal_id)).toBeUndefined();
    // An import that names a merged label by its id finds the kept one
    const byFormerId: any = await internalLoadById(testContext, ADMIN_USER, mergedA.standard_id);
    expect(byFormerId?.internal_id).toBe(kept.internal_id);
    expect(byFormerId.x_opencti_stix_ids).toEqual(expect.arrayContaining([mergedA.standard_id, mergedB.standard_id]));
    // One merge event, of the whole merge: the kept label and every merged one
    expect(await redisGetLabelMergePendingEvent(kept.internal_id)).toBeNull();
    const events = await mergeEventsOf(kept.standard_id);
    expect(events.length).toBe(1);
    expect(events[0].context.sources.map((source: any) => source.id).sort()).toEqual([mergedA.standard_id, mergedB.standard_id].sort());
    // A new merge can start
    expect((await labelMergePreview(testContext, ADMIN_USER, [kept.id, labels.genericKept.id])).target.label.internal_id).toBe(kept.internal_id);
  });

  it('changes nothing when run again', async () => {
    const { kept, mergedA, mergedB } = labels;
    const merged: any = await executeLabelMerge(testContext, ADMIN_USER, kept.internal_id, [mergedA.internal_id, mergedB.internal_id]);
    expect(merged.internal_id).toBe(kept.internal_id);
    for (const key of ['onKept', 'onKeptAndA', 'onKeptAndB', 'onA']) {
      expect(await labelsOf(malwares[key])).toEqual([kept.internal_id]);
    }
  });

  it('runs a generic merge of labels, as a replayed stream does, as the same bulk merge, and again without change', async () => {
    const { genericKept, genericMerged } = labels;
    // The stream of another platform names the labels by their standard ids
    const merged: any = await stixObjectMerge(testContext, ADMIN_USER, genericKept.standard_id, [genericMerged.standard_id]);
    expect(merged.internal_id).toBe(genericKept.internal_id);
    expect(await labelsOf(malwares.onGenericMerged)).toEqual([genericKept.internal_id]);
    expect(await labelsOf(malwares.onGenericKept)).toEqual([genericKept.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, genericMerged.internal_id)).toBeUndefined();
    // The same event replayed: the merged label now resolves to the kept one
    const replayed: any = await stixObjectMerge(testContext, ADMIN_USER, genericKept.standard_id, [genericMerged.standard_id]);
    expect(replayed.internal_id).toBe(genericKept.internal_id);
  });

  it('refuses a generic merge of labels to a user who cannot manage labels', async () => {
    const { kept, genericKept } = labels;
    await expect(stixObjectMerge(testContext, buildStandardUser([]), kept.id, [genericKept.id])).rejects.toThrowError('You are not allowed to merge labels.');
    expect(await internalLoadById(testContext, ADMIN_USER, genericKept.internal_id)).toBeDefined();
  });
});

describe('Label merge: labels locked while it runs', () => {
  const suffix = Date.now();
  const labels: Record<string, BasicStoreEntityLabel> = {};
  let malware: BasicStoreEntity;

  beforeAll(async () => {
    for (const name of ['kept', 'merged', 'other', 'another']) {
      labels[name] = await addLabel(testContext, ADMIN_USER, { value: `merge-lock-${name}-${suffix}` });
    }
    // kept is the most used, so the merge keeps it
    malware = await createEntity(testContext, ADMIN_USER, { name: `Label merge lock ${suffix}`, objectLabel: [labels.kept.id] }, ENTITY_TYPE_MALWARE) as BasicStoreEntity;
  });

  afterAll(async () => {
    await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
    for (const label of Object.values(labels)) {
      if (await internalLoadById(testContext, ADMIN_USER, label.internal_id)) {
        await labelDelete(testContext, ADMIN_USER, label.id);
      }
    }
  });

  it('refuses to edit, delete or merge the labels of a running merge, and frees them once it ends', async () => {
    const { kept, merged, other, another } = labels;
    await withTaskManagerPaused(async () => {
      const task: any = await mergeLabels(testContext, ADMIN_USER, [merged.id, kept.id]);
      try {
        expect(task.task_ids).toEqual([kept.internal_id]);
        const rename = [{ key: 'color', value: ['#000000'] }];
        await expect(labelEditField(testContext, ADMIN_USER, kept.id, rename)).rejects.toThrowError('A merge is in progress');
        await expect(labelEditField(testContext, ADMIN_USER, merged.id, rename)).rejects.toThrowError('A merge is in progress');
        await expect(labelDelete(testContext, ADMIN_USER, merged.id)).rejects.toThrowError('A merge is in progress');
        // Through the generic merge, by the bulk merge or by the entity merge
        await expect(stixObjectMerge(testContext, ADMIN_USER, other.id, [merged.id])).rejects.toThrowError('A merge is in progress');
        await expect(mergeEntities(testContext, ADMIN_USER, other.id, [kept.id])).rejects.toThrowError('A merge is in progress');
        // Other labels are free, and entities can still be labelled with the merged ones
        await labelEditField(testContext, ADMIN_USER, other.id, rename);
        await stixObjectMerge(testContext, ADMIN_USER, other.id, [another.id]);
        await createRelation(testContext, ADMIN_USER, { fromId: malware.id, toId: merged.id, relationship_type: RELATION_OBJECT_LABEL });
      } finally {
        await deleteTask(testContext, ADMIN_USER, task.id);
      }
      await labelEditField(testContext, ADMIN_USER, merged.id, [{ key: 'color', value: ['#ffffff'] }]);
    });
  });
});

describe('Label merge: resume, fallbacks and drafts', () => {
  const suffix = Date.now();
  const labels: Record<string, BasicStoreEntityLabel> = {};
  const malwares: Record<string, BasicStoreEntity> = {};
  const draftIds: string[] = [];

  const labelsOf = async (entity: BasicStoreEntity): Promise<string[]> => {
    const raw = await elRawGet({ index: entity._index, id: entity.internal_id });
    return raw._source[buildRefRelationKey(RELATION_OBJECT_LABEL)] ?? [];
  };

  beforeAll(async () => {
    for (const name of ['kept', 'stoppedA', 'stoppedB', 'flagOffKept', 'flagOffMerged', 'mixed', 'staleKept', 'staleGone', 'staleNext', 'orphanKept', 'orphanGone', 'unfinishedKept', 'unfinishedSource', 'unfinishedOther', 'lastPassKept', 'lastPassGone', 'subsetKept', 'subsetLeftOut', 'subsetNamed', 'supersetKept', 'supersetLeft1', 'supersetLeft2', 'supersetAdded', 'replayKept', 'replayGoneA', 'replayGoneB']) {
      labels[name] = await addLabel(testContext, ADMIN_USER, { value: `merge-resume-${name}-${suffix}` });
    }
    const { kept, stoppedA, stoppedB, flagOffKept, flagOffMerged, staleNext, orphanGone, lastPassGone } = labels;
    const labelSets: Record<string, string[]> = {
      onA: [stoppedA.id],
      onB: [stoppedB.id],
      onKeptAndA: [kept.id, stoppedA.id],
      onFlagOffMerged: [flagOffMerged.id],
      onFlagOffKept: [flagOffKept.id],
      onStaleNext: [staleNext.id],
      onOrphanGone: [orphanGone.id],
      onLastPassGone: [lastPassGone.id],
      plainA: [],
      plainB: [],
    };
    for (const [key, objectLabel] of Object.entries(labelSets)) {
      malwares[key] = await createEntity(testContext, ADMIN_USER, { name: `Label merge resume ${key} ${suffix}`, objectLabel }, ENTITY_TYPE_MALWARE) as BasicStoreEntity;
    }
  });

  afterAll(async () => {
    for (const draftId of draftIds) {
      await queryAsAdminWithSuccess({ query: gql`mutation($id: ID!) { draftWorkspaceDelete(id: $id) }`, variables: { id: draftId } });
    }
    for (const malware of Object.values(malwares)) {
      if (await internalLoadById(testContext, ADMIN_USER, malware.internal_id)) {
        await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
      }
    }
    for (const label of Object.values(labels)) {
      if (await internalLoadById(testContext, ADMIN_USER, label.internal_id)) {
        await labelDelete(testContext, ADMIN_USER, label.id);
      }
    }
  });

  it('resumes a merge that stopped while it deleted the merged labels, and publishes the event of the whole merge', async () => {
    const { kept, stoppedA, stoppedB } = labels;
    // What a run did before it stopped: moved the refs, built the event, gave the kept label the ids of the merged ones,
    // deleted the first merged label
    await redirectRefsInBulk(testContext, RELATION_OBJECT_LABEL, [stoppedA.internal_id, stoppedB.internal_id], { id: kept.internal_id, name: kept.value });
    const keptStore = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, kept.internal_id) as StoreObject;
    const sources = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [stoppedA.internal_id, stoppedB.internal_id]);
    const event = await buildMergeEvent(ADMIN_USER, keptStore, keptStore, sources);
    await redisSetLabelMergePendingEvent(kept.internal_id, { sourceIds: sources.map((source) => source.internal_id), event });
    await elReplace(testContext, keptStore._index, kept.internal_id, { doc: { x_opencti_stix_ids: [stoppedA.standard_id, stoppedB.standard_id] } });
    await elDeleteElements(testContext, ADMIN_USER, sources.filter((source) => source.internal_id === stoppedA.internal_id));

    await executeLabelMerge(testContext, ADMIN_USER, kept.internal_id, [stoppedA.internal_id, stoppedB.internal_id]);
    for (const key of ['onA', 'onB', 'onKeptAndA']) {
      expect(await labelsOf(malwares[key])).toEqual([kept.internal_id]);
    }
    expect(await internalLoadById(testContext, ADMIN_USER, stoppedB.internal_id)).toBeUndefined();
    const keptAfter: any = await internalLoadById(testContext, ADMIN_USER, kept.internal_id);
    expect(keptAfter.x_opencti_stix_ids).toEqual(expect.arrayContaining([stoppedA.standard_id, stoppedB.standard_id]));
    // The event left pending is the one published, with the label deleted before the stop
    expect(await redisGetLabelMergePendingEvent(kept.internal_id)).toBeNull();
    const events = await mergeEventsOf(kept.standard_id);
    expect(events.length).toBe(1);
    expect(events[0].context.sources.map((source: any) => source.id).sort()).toEqual([stoppedA.standard_id, stoppedB.standard_id].sort());
  });

  it('publishes first the event that a merge whose retries ran out left on the kept label', async () => {
    const { staleKept, staleGone, staleNext } = labels;
    // What the failed merge left: its event, and its merged label deleted
    const keptStore = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, staleKept.internal_id) as StoreObject;
    const goneSources = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [staleGone.internal_id]);
    const staleEvent = await buildMergeEvent(ADMIN_USER, keptStore, keptStore, goneSources);
    await redisSetLabelMergePendingEvent(staleKept.internal_id, { sourceIds: [staleGone.internal_id], event: staleEvent });
    await elDeleteInstances(testContext, goneSources);

    await executeLabelMerge(testContext, ADMIN_USER, staleKept.internal_id, [staleNext.internal_id]);
    expect(await labelsOf(malwares.onStaleNext)).toEqual([staleKept.internal_id]);
    expect(await redisGetLabelMergePendingEvent(staleKept.internal_id)).toBeNull();
    // Both merges reach the stream, the latest first
    const events = await mergeEventsOf(staleKept.standard_id);
    expect(events.map((event) => event.context.sources.map((source: any) => source.id))).toEqual([[staleNext.standard_id], [staleGone.standard_id]]);
    // The history entry tells how many entities got the kept label
    expect(events[0].message).toContain('(1 re-labelled entity)');
  });

  it('refuses a merge into a label whose previous merge stopped before deleting its labels, until that merge runs again', async () => {
    const { unfinishedKept, unfinishedSource, unfinishedOther } = labels;
    const keptStore = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, unfinishedKept.internal_id) as StoreObject;
    const unfinishedSources = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [unfinishedSource.internal_id]);
    const event = await buildMergeEvent(ADMIN_USER, keptStore, keptStore, unfinishedSources);
    await redisSetLabelMergePendingEvent(unfinishedKept.internal_id, { sourceIds: [unfinishedSource.internal_id], event });

    await expect(executeLabelMerge(testContext, ADMIN_USER, unfinishedKept.internal_id, [unfinishedOther.internal_id]))
      .rejects.toThrowError('A previous merge into this label is not finished');
    expect(await internalLoadById(testContext, ADMIN_USER, unfinishedOther.internal_id)).toBeDefined();
    expect(await mergeEventsOf(unfinishedKept.standard_id)).toEqual([]);
    // The same merge again finishes it, then the other one runs
    await executeLabelMerge(testContext, ADMIN_USER, unfinishedKept.internal_id, [unfinishedSource.internal_id]);
    await executeLabelMerge(testContext, ADMIN_USER, unfinishedKept.internal_id, [unfinishedOther.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, unfinishedSource.internal_id)).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, unfinishedOther.internal_id)).toBeUndefined();
    expect((await mergeEventsOf(unfinishedKept.standard_id)).length).toBe(2);
  });

  it('refuses a merge that names only part of the labels a stopped merge left, so none of them is deleted unasked', async () => {
    const { subsetKept, subsetLeftOut, subsetNamed } = labels;
    // What a stopped merge of two labels left: both are still there, so neither is merged until they are named again
    const keptStore = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, subsetKept.internal_id) as StoreObject;
    const stoppedSources = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [subsetLeftOut.internal_id, subsetNamed.internal_id]);
    const event = await buildMergeEvent(ADMIN_USER, keptStore, keptStore, stoppedSources);
    await redisSetLabelMergePendingEvent(subsetKept.internal_id, {
      sourceIds: [subsetLeftOut.internal_id, subsetNamed.internal_id],
      event,
    });

    await expect(executeLabelMerge(testContext, ADMIN_USER, subsetKept.internal_id, [subsetNamed.internal_id]))
      .rejects.toThrowError('A previous merge into this label is not finished');
    // The label the request left out is untouched, and so is the one it named
    expect(await internalLoadById(testContext, ADMIN_USER, subsetLeftOut.internal_id)).toBeDefined();
    expect(await internalLoadById(testContext, ADMIN_USER, subsetNamed.internal_id)).toBeDefined();
    expect(await mergeEventsOf(subsetKept.standard_id)).toEqual([]);
    // Naming them both runs the merge the stopped one had started
    await executeLabelMerge(testContext, ADMIN_USER, subsetKept.internal_id, [subsetLeftOut.internal_id, subsetNamed.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, subsetLeftOut.internal_id)).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, subsetNamed.internal_id)).toBeUndefined();
    expect((await mergeEventsOf(subsetKept.standard_id)).length).toBe(1);
  });

  it('refuses a merge that adds a label to the ones a stopped merge left, so it is not merged under the stopped event', async () => {
    const { supersetKept, supersetLeft1, supersetLeft2, supersetAdded } = labels;
    // What a stopped merge of two labels left: both are still there, and its event names those two alone
    const keptStore = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, supersetKept.internal_id) as StoreObject;
    const stoppedSources = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [supersetLeft1.internal_id, supersetLeft2.internal_id]);
    const event = await buildMergeEvent(ADMIN_USER, keptStore, keptStore, stoppedSources);
    await redisSetLabelMergePendingEvent(supersetKept.internal_id, {
      sourceIds: [supersetLeft1.internal_id, supersetLeft2.internal_id],
      event,
    });

    await expect(executeLabelMerge(testContext, ADMIN_USER, supersetKept.internal_id, [
      supersetLeft1.internal_id,
      supersetLeft2.internal_id,
      supersetAdded.internal_id,
    ])).rejects.toThrowError('A previous merge into this label is not finished');
    // The label the request added is untouched: merging it here would delete it under an event that never names it
    expect(await internalLoadById(testContext, ADMIN_USER, supersetAdded.internal_id)).toBeDefined();
    expect(await internalLoadById(testContext, ADMIN_USER, supersetLeft1.internal_id)).toBeDefined();
    expect(await mergeEventsOf(supersetKept.standard_id)).toEqual([]);
    // Naming the stopped merge's labels alone runs it, and leaves the added one out
    await executeLabelMerge(testContext, ADMIN_USER, supersetKept.internal_id, [supersetLeft1.internal_id, supersetLeft2.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, supersetLeft1.internal_id)).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, supersetLeft2.internal_id)).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, supersetAdded.internal_id)).toBeDefined();
    expect((await mergeEventsOf(supersetKept.standard_id)).length).toBe(1);
  });

  it('replays a generic merge of several labels already merged without failing on their former ids', async () => {
    const { replayKept, replayGoneA, replayGoneB } = labels;
    await executeLabelMerge(testContext, ADMIN_USER, replayKept.internal_id, [replayGoneA.internal_id, replayGoneB.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, replayGoneA.internal_id)).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, replayGoneB.internal_id)).toBeUndefined();
    const eventsAfterMerge = (await mergeEventsOf(replayKept.standard_id)).length;

    // The stream of another platform replays it: both former ids now lead to the kept label, and it changes nothing
    await mergeAsLabelMerge(testContext, ADMIN_USER, replayKept.internal_id, [replayGoneA.standard_id, replayGoneB.standard_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, replayKept.internal_id)).toBeDefined();
    expect((await mergeEventsOf(replayKept.standard_id)).length).toBe(eventsAfterMerge);
  });

  it('finishes, through a generic merge named by former ids, the last pass of a merge whose labels were just deleted', async () => {
    const { lastPassKept, lastPassGone } = labels;
    // What a run left when its last pass failed: its labels deleted a moment ago, their ids on the kept label,
    // its event published, and a relation added meanwhile
    const keptStore = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, lastPassKept.internal_id) as StoreObject;
    const goneSources = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [lastPassGone.internal_id]);
    const event = await buildMergeEvent(ADMIN_USER, keptStore, keptStore, goneSources);
    await redisSetLabelMergePendingEvent(lastPassKept.internal_id, { sourceIds: [lastPassGone.internal_id], event, published: true });
    await elReplace(testContext, keptStore._index, lastPassKept.internal_id, { doc: { x_opencti_stix_ids: [lastPassGone.standard_id] } });
    await elDeleteInstances(testContext, goneSources);
    await redisAddDeletions([lastPassGone.internal_id]);

    await mergeAsLabelMerge(testContext, ADMIN_USER, lastPassKept.internal_id, [lastPassGone.standard_id]);
    expect(await labelsOf(malwares.onLastPassGone)).toEqual([lastPassKept.internal_id]);
    expect(await redisGetLabelMergePendingEvent(lastPassKept.internal_id)).toBeNull();
    // Its event was already published
    expect(await mergeEventsOf(lastPassKept.standard_id)).toEqual([]);
  });

  it('redirects the refs still pointing to a merged label once it is deleted', async () => {
    const { orphanKept, orphanGone } = labels;
    // A label is added to an entity after the refs were moved: the merged label is deleted without its relations
    const [gone] = await storeLoadByIdsWithRefs(testContext, ADMIN_USER, [orphanGone.internal_id]);
    await elDeleteInstances(testContext, [gone]);
    expect(await labelsOf(malwares.onOrphanGone)).toEqual([orphanGone.internal_id]);

    await executeLabelMerge(testContext, ADMIN_USER, orphanKept.internal_id, [orphanGone.internal_id]);
    expect(await labelsOf(malwares.onOrphanGone)).toEqual([orphanKept.internal_id]);
  });

  it('refuses to run a merge when the feature is disabled, for a task created before', async () => {
    const { flagOffKept, flagOffMerged } = labels;
    const enabledFlags = ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
    try {
      await expect(executeLabelMerge(testContext, ADMIN_USER, flagOffKept.internal_id, [flagOffMerged.internal_id])).rejects.toThrowError('Feature is disabled');
    } finally {
      ENABLED_FEATURE_FLAGS.push(...enabledFlags);
    }
    expect(await labelsOf(malwares.onFlagOffMerged)).toEqual([flagOffMerged.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, flagOffMerged.internal_id)).toBeDefined();
  });

  it('leaves a generic merge that is not one of labels to the entity merge', async () => {
    const { kept, mixed } = labels;
    const { plainA, plainB } = malwares;
    // Not labels, a target that is not a label, a source that is not a label
    expect(await mergeAsLabelMerge(testContext, ADMIN_USER, plainA.internal_id, [plainB.internal_id])).toBeUndefined();
    expect(await mergeAsLabelMerge(testContext, ADMIN_USER, plainA.internal_id, [mixed.internal_id])).toBeUndefined();
    expect(await mergeAsLabelMerge(testContext, ADMIN_USER, kept.internal_id, [plainA.internal_id])).toBeUndefined();
    expect(await internalLoadById(testContext, ADMIN_USER, mixed.internal_id)).toBeDefined();
    // The entity merge still runs for other objects
    const merged: any = await stixObjectMerge(testContext, ADMIN_USER, plainA.internal_id, [plainB.internal_id]);
    expect(merged.internal_id).toBe(plainA.internal_id);
    expect(await internalLoadById(testContext, ADMIN_USER, plainB.internal_id)).toBeUndefined();
  });

  it('refuses a generic merge of labels when the feature is disabled, as before', async () => {
    const { flagOffKept, flagOffMerged } = labels;
    const enabledFlags = ENABLED_FEATURE_FLAGS.splice(0, ENABLED_FEATURE_FLAGS.length);
    try {
      expect(await mergeAsLabelMerge(testContext, ADMIN_USER, flagOffKept.internal_id, [flagOffMerged.internal_id])).toBeUndefined();
      // The entity merge doesn't take labels
      await expect(stixObjectMerge(testContext, ADMIN_USER, flagOffKept.internal_id, [flagOffMerged.internal_id])).rejects.toThrowError('Unsupported entity type for merging');
    } finally {
      ENABLED_FEATURE_FLAGS.push(...enabledFlags);
    }
    expect(await labelsOf(malwares.onFlagOffMerged)).toEqual([flagOffMerged.internal_id]);
    expect(await internalLoadById(testContext, ADMIN_USER, flagOffMerged.internal_id)).toBeDefined();
  });

  it('refuses to merge labels in a draft', async () => {
    const { kept, mixed } = labels;
    const result = await queryAsAdminWithSuccess({
      query: gql`mutation($input: DraftWorkspaceAddInput!) { draftWorkspaceAdd(input: $input) { id } }`,
      variables: { input: { name: `Label merge draft ${suffix}` } },
    });
    const draftId = result.data.draftWorkspaceAdd.id as string;
    draftIds.push(draftId);
    const draftContext = { ...testContext, draft_context: draftId };
    await expect(labelMergePreview(draftContext, ADMIN_USER, [kept.id, mixed.id])).rejects.toThrowError('Labels cannot be merged in a draft');
    await expect(mergeLabels(draftContext, ADMIN_USER, [kept.id, mixed.id])).rejects.toThrowError('Labels cannot be merged in a draft');
    await expect(stixObjectMerge(draftContext, ADMIN_USER, kept.id, [mixed.id])).rejects.toThrowError('Labels cannot be merged in a draft');
    expect(await internalLoadById(testContext, ADMIN_USER, mixed.internal_id)).toBeDefined();
  });
});
