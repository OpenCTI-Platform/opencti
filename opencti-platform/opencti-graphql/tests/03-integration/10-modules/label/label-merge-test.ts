import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, buildStandardUser, testContext, USER_EDITOR } from '../../../utils/testQuery';
import { queryAsAdmin, queryAsUserIsExpectedForbidden } from '../../../utils/testQueryHelper';
import { addLabel, labelDelete } from '../../../../src/domain/label';
import { createEntity, deleteElementById } from '../../../../src/database/middleware';
import { deleteTask } from '../../../../src/domain/backgroundTask';
import { wait } from '../../../../src/database/utils';
import { lockResources } from '../../../../src/lock/master-lock';
import conf, { ENABLED_FEATURE_FLAGS } from '../../../../src/config/conf';
import { labelMergePreview, mergeLabels } from '../../../../src/modules/label/label-merge';
import { ENTITY_TYPE_MALWARE } from '../../../../src/schema/stixDomainObject';
import type { BasicStoreEntity } from '../../../../src/types/store';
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
