import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { addLabel, labelDelete } from '../../../src/domain/label';
import { createEntity, deleteElementById } from '../../../src/database/middleware';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { elRawGet, elRawUpdateByQuery } from '../../../src/database/engine';
import { countEntitiesWithRefs, countRelationsTo, redirectRefsInBulk, type BulkRefProgress } from '../../../src/database/meta-ref-bulk';
import { buildRefRelationKey } from '../../../src/schema/general';
import { READ_INDEX_STIX_META_RELATIONSHIPS } from '../../../src/database/utils';
import { RELATION_OBJECT_LABEL } from '../../../src/schema/stixRefRelationship';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { BasicStoreEntityLabel } from '../../../src/modules/label/label-types';

const LABEL_FIELD = buildRefRelationKey(RELATION_OBJECT_LABEL);

describe('Bulk redirection of meta refs', () => {
  const suffix = Date.now();
  const labels: Record<string, BasicStoreEntityLabel> = {};
  const malwares: Record<string, BasicStoreEntity> = {};
  // Dates of each entity before the operation
  const datesBefore: Record<string, { updated_at: string; modified: string; refreshed_at: string }> = {};

  const rawOf = async (entity: BasicStoreEntity) => (await elRawGet({ index: entity._index, id: entity.internal_id }))._source;
  const labelRelationsOf = async (entity: BasicStoreEntity) => {
    const relations = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, RELATION_OBJECT_LABEL, { fromId: entity.internal_id });
    return relations.map((relation) => relation.toId).sort();
  };
  const snapshotDates = async () => {
    for (const [key, malware] of Object.entries(malwares)) {
      const { updated_at, modified, refreshed_at } = await rawOf(malware);
      datesBefore[key] = { updated_at, modified, refreshed_at };
    }
  };

  beforeAll(async () => {
    for (const name of ['target', 'sourceA', 'sourceB', 'removed']) {
      labels[name] = await addLabel(testContext, ADMIN_USER, { value: `bulk-ref-${name}-${suffix}` });
    }
    const { target, sourceA, sourceB, removed } = labels;
    const labelSets: Record<string, string[]> = {
      onA: [sourceA.id],
      onAAndTarget: [sourceA.id, target.id],
      onAAndB: [sourceA.id, sourceB.id],
      onB: [sourceB.id],
      onTarget: [target.id],
      onTargetAndRemoved: [target.id, removed.id],
      unlabelled: [],
    };
    for (const [key, objectLabel] of Object.entries(labelSets)) {
      malwares[key] = await createEntity(testContext, ADMIN_USER, { name: `Bulk ref ${key} ${suffix}`, objectLabel }, ENTITY_TYPE_MALWARE) as BasicStoreEntity;
    }
  });

  afterAll(async () => {
    for (const malware of Object.values(malwares)) {
      await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
    }
    for (const label of Object.values(labels)) {
      await labelDelete(testContext, ADMIN_USER, label.id);
    }
  });

  it('redirects the refs of the sources to the target, with a single ref per entity', async () => {
    const { target, sourceA, sourceB } = labels;
    await snapshotDates();
    const progress: BulkRefProgress[] = [];
    await redirectRefsInBulk(testContext, RELATION_OBJECT_LABEL, [sourceA.internal_id, sourceB.internal_id], { id: target.internal_id, name: target.value }, async (p) => {
      progress.push(p);
    });
    // Nothing points to the sources anymore
    expect(await countRelationsTo(RELATION_OBJECT_LABEL, [sourceA.internal_id, sourceB.internal_id])).toBe(0);
    expect(await countEntitiesWithRefs(RELATION_OBJECT_LABEL, [sourceA.internal_id, sourceB.internal_id])).toBe(0);
    // Every entity that had a source carries the target once, in its ref field and in its relations
    for (const key of ['onA', 'onAAndTarget', 'onAAndB', 'onB', 'onTarget']) {
      expect((await rawOf(malwares[key]))[LABEL_FIELD]).toEqual([target.internal_id]);
      expect(await labelRelationsOf(malwares[key])).toEqual([target.internal_id]);
    }
    expect((await rawOf(malwares.unlabelled))[LABEL_FIELD]).toBeUndefined();
    // Progress counts 5 relations (onA 1, onAAndTarget 1, onAAndB 2, onB 1) and 4 entities, and ends complete
    const last = progress[progress.length - 1];
    expect(last.expected).toBe(5 + 4);
    expect(last.processed).toBe(last.expected);
  });

  it('changes the dates of the entities that gain the target only', async () => {
    for (const key of ['onA', 'onAAndB', 'onB']) {
      const after = await rawOf(malwares[key]);
      expect(after.updated_at > datesBefore[key].updated_at).toBe(true);
      expect(after.modified > datesBefore[key].modified).toBe(true);
      expect(after.refreshed_at > datesBefore[key].refreshed_at).toBe(true);
    }
    // onAAndTarget only lost a duplicate, onTarget and unlabelled were not concerned
    for (const key of ['onAAndTarget', 'onTarget', 'unlabelled']) {
      const after = await rawOf(malwares[key]);
      expect({ updated_at: after.updated_at, modified: after.modified, refreshed_at: after.refreshed_at }).toEqual(datesBefore[key]);
    }
  });

  it('changes nothing when it runs again', async () => {
    const { target, sourceA, sourceB } = labels;
    await snapshotDates();
    const progress: BulkRefProgress[] = [];
    await redirectRefsInBulk(testContext, RELATION_OBJECT_LABEL, [sourceA.internal_id, sourceB.internal_id], { id: target.internal_id, name: target.value }, async (p) => {
      progress.push(p);
    });
    expect(progress).toEqual([]);
    for (const [key, malware] of Object.entries(malwares)) {
      const after = await rawOf(malware);
      expect({ updated_at: after.updated_at, modified: after.modified, refreshed_at: after.refreshed_at }).toEqual(datesBefore[key]);
    }
  });

  it('removes the refs when there is no target', async () => {
    const { target, removed } = labels;
    await snapshotDates();
    await redirectRefsInBulk(testContext, RELATION_OBJECT_LABEL, [removed.internal_id], null);
    expect(await countRelationsTo(RELATION_OBJECT_LABEL, [removed.internal_id])).toBe(0);
    const after = await rawOf(malwares.onTargetAndRemoved);
    expect(after[LABEL_FIELD]).toEqual([target.internal_id]);
    expect(await labelRelationsOf(malwares.onTargetAndRemoved)).toEqual([target.internal_id]);
    expect(after.updated_at > datesBefore.onTargetAndRemoved.updated_at).toBe(true);
  });

  it('refuses a target that is also a source', async () => {
    const { target } = labels;
    await expect(redirectRefsInBulk(testContext, RELATION_OBJECT_LABEL, [target.internal_id], { id: target.internal_id, name: target.value }))
      .rejects.toThrowError('The target of a bulk ref operation cannot be one of its sources');
  });
});

describe('Bulk redirection of meta refs: a ref to the target added meanwhile', () => {
  const suffix = Date.now();
  let target: BasicStoreEntityLabel;
  let source: BasicStoreEntityLabel;
  let malware: BasicStoreEntity;
  const rawOf = async (entity: BasicStoreEntity) => (await elRawGet({ index: entity._index, id: entity.internal_id }))._source;
  const labelRelationsOf = async (entity: BasicStoreEntity) => {
    const relations = await fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, RELATION_OBJECT_LABEL, { fromId: entity.internal_id });
    return relations.map((relation) => relation.toId).sort();
  };

  beforeAll(async () => {
    target = await addLabel(testContext, ADMIN_USER, { value: `bulk-ref-dup-target-${suffix}` });
    source = await addLabel(testContext, ADMIN_USER, { value: `bulk-ref-dup-source-${suffix}` });
    malware = await createEntity(testContext, ADMIN_USER, { name: `Bulk ref dup ${suffix}`, objectLabel: [source.id, target.id] }, ENTITY_TYPE_MALWARE) as BasicStoreEntity;
  });

  afterAll(async () => {
    await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
    await labelDelete(testContext, ADMIN_USER, target.id);
    await labelDelete(testContext, ADMIN_USER, source.id);
  });

  it('removes the second relation to the target of an entity that got the target while its relation to a source was redirected', async () => {
    // The state such a race leaves: the relation to the source already points to the target, beside the one just added
    await elRawUpdateByQuery({
      index: READ_INDEX_STIX_META_RELATIONSHIPS,
      refresh: true,
      body: {
        query: {
          bool: {
            filter: [
              { term: { 'relationship_type.keyword': RELATION_OBJECT_LABEL } },
              { nested: { path: 'connections', query: { term: { 'connections.internal_id.keyword': source.internal_id } } } },
            ],
          },
        },
        script: {
          source: 'for (c in ctx._source.connections) { if (c.internal_id == params.from) { c.internal_id = params.to; c.name = params.name; } }',
          params: { from: source.internal_id, to: target.internal_id, name: target.value },
        },
      },
    });
    expect(await labelRelationsOf(malware)).toEqual([target.internal_id, target.internal_id]);

    await redirectRefsInBulk(testContext, RELATION_OBJECT_LABEL, [source.internal_id], { id: target.internal_id, name: target.value });
    expect((await rawOf(malware))[LABEL_FIELD]).toEqual([target.internal_id]);
    expect(await labelRelationsOf(malware)).toEqual([target.internal_id]);
  });
});
