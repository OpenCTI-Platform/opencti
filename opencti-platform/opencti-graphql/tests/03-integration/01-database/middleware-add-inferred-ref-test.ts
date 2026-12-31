import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createInferredRelation, deleteElementById, deleteInferredRuleElement, stixLoadById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { stixObjectOrRelationshipAddRefRelation, stixObjectOrRelationshipAddRefRelations } from '../../../src/domain/stixObjectOrStixRelationship';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import { createRuleContent } from '../../../src/rules/rules-utils';
import { READ_INDEX_INFERRED_RELATIONSHIPS, READ_RELATIONSHIPS_INDICES_WITHOUT_INFERRED } from '../../../src/database/utils';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_OBJECT, RELATION_OBJECT_MARKING } from '../../../src/schema/stixRefRelationship';
import { ENTITY_TYPE_MARKING_DEFINITION } from '../../../src/schema/stixMetaObject';
import { ABSTRACT_STIX_CORE_OBJECT } from '../../../src/schema/general';
import { generateStandardId, MARKING_TLP_GREEN, MARKING_TLP_RED } from '../../../src/schema/identifier';
import { addDraftWorkspace, deleteDraftWorkspace } from '../../../src/modules/draftWorkspace/draftWorkspace-domain';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { executionContext } from '../../../src/utils/access';
import type { BasicStoreBase, BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';

const suffix = Date.now();

// #21352: adding a ref that the element already carries through inference only
describe('Add a ref that only exists as inferred', () => {
  const createdIds: Array<{ id: string; type: string }> = [];
  const draftIds: string[] = [];
  let greenId: string;
  let redId: string;

  const create = async (type: string, input: Record<string, unknown>) => {
    const element = await createEntity(testContext, ADMIN_USER, input, type) as BasicStoreEntity;
    createdIds.push({ id: element.internal_id, type });
    return element;
  };
  const addRef = (id: string, toId: string, type: string, context = testContext) => {
    return stixObjectOrRelationshipAddRefRelation(context, ADMIN_USER, id, { toId, relationship_type: type }, ABSTRACT_STIX_CORE_OBJECT);
  };
  const createMalware = (name: string, objectMarking: string[] = []) => create(ENTITY_TYPE_MALWARE, { name: `${name} ${suffix}`, objectMarking });
  const createReport = (name: string) => create(ENTITY_TYPE_CONTAINER_REPORT, { name: `${name} ${suffix}`, published: '2022-01-01T00:00:00.000Z' });
  const infer = async (fromId: string, toId: string, relationshipType: string) => {
    const rule = createRuleContent('attribution_use', [fromId, toId], [fromId, toId]);
    await createInferredRelation(testContext, { fromId, toId, relationship_type: relationshipType }, rule);
  };
  const relations = (fromId: string, toId: string, relationshipType: string, indices: string[]) => {
    return fullRelationsList<BasicStoreRelation>(testContext, ADMIN_USER, relationshipType, { fromId, toId, indices });
  };
  const manual = (fromId: string, toId: string, type: string) => relations(fromId, toId, type, READ_RELATIONSHIPS_INDICES_WITHOUT_INFERRED);
  const inferred = (fromId: string, toId: string, type: string) => relations(fromId, toId, type, [READ_INDEX_INFERRED_RELATIONSHIPS]);
  // Update events published on the stream for an element since an event
  const updatesSince = async (startEventId: string, elementId: string) => {
    const updates: any[] = [];
    await fetchStreamEventsRangeFromEventId<any>(startEventId, (events) => {
      const isUpdateOfElement = (d: any) => d.type === 'update' && Object.values<any>(d.data.extensions ?? {}).some((ext) => ext.id === elementId);
      updates.push(...events.map((e) => e.data).filter(isUpdateOfElement));
    }, { streamBatchSize: 5000 });
    return updates;
  };
  const lastEventId = async () => (await fetchStreamInfo()).lastEventId;
  const loadedRefIds = async (id: string, key: string) => {
    const element = await storeLoadByIdWithRefs(testContext, ADMIN_USER, id) as any;
    // The loader lists a ref once per relationship, manual and inferred
    return [...new Set((element[key] ?? []).map((r: BasicStoreBase) => r.internal_id))];
  };

  beforeAll(async () => {
    greenId = (await internalLoadById<BasicStoreBase>(testContext, ADMIN_USER, MARKING_TLP_GREEN)).internal_id;
    redId = (await internalLoadById<BasicStoreBase>(testContext, ADMIN_USER, MARKING_TLP_RED)).internal_id;
  });

  afterAll(async () => {
    for (const draftId of draftIds) {
      await deleteDraftWorkspace(testContext, ADMIN_USER, draftId);
    }
    for (const { id, type } of createdIds.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, type, { forceDelete: true }).catch(() => {});
    }
  });

  it('RFC-OCTI-0043/TST-001 records an added marking without any update event', async () => {
    const malware = await createMalware('inferred marking');
    await infer(malware.internal_id, greenId, RELATION_OBJECT_MARKING);
    expect(await inferred(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(1);
    const start = await lastEventId();

    await addRef(malware.internal_id, greenId, RELATION_OBJECT_MARKING);

    expect(await manual(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(1);
    expect(await inferred(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(1);
    const stix = await stixLoadById(testContext, ADMIN_USER, malware.internal_id) as any;
    expect(stix.object_marking_refs).toHaveLength(1);
    expect(await updatesSince(start, malware.internal_id)).toHaveLength(0);
  });

  it('RFC-OCTI-0043/TST-002 publishes a container object that becomes a manual ref', async () => {
    const malware = await createMalware('inferred object');
    const report = await createReport('inferred object report');
    await infer(report.internal_id, malware.internal_id, RELATION_OBJECT);
    const start = await lastEventId();

    await addRef(report.internal_id, malware.internal_id, RELATION_OBJECT);

    expect(await manual(report.internal_id, malware.internal_id, RELATION_OBJECT)).toHaveLength(1);
    expect(await loadedRefIds(report.internal_id, 'objects')).toEqual([malware.internal_id]);
    const updates = await updatesSince(start, report.internal_id);
    expect(updates).toHaveLength(1);
    expect(updates[0].data.object_refs).toEqual([malware.standard_id]);
    expect(updates[0].context.changes.flatMap((c: any) => c.changes_added ?? []).map((c: any) => c.raw)).toEqual([malware.internal_id]);
    expect(updates[0].data.extensions[STIX_EXT_OCTI].object_refs_inferred).toEqual([malware.standard_id]);
  });

  it('RFC-OCTI-0043/TST-003 reports every new manual object, inferred or not, in one event', async () => {
    const inferredMalware = await createMalware('mixed inferred');
    const newMalware = await createMalware('mixed new');
    const report = await createReport('mixed report');
    await infer(report.internal_id, inferredMalware.internal_id, RELATION_OBJECT);
    const start = await lastEventId();

    const input = { toIds: [inferredMalware.internal_id, newMalware.internal_id, newMalware.internal_id], relationship_type: RELATION_OBJECT };
    await stixObjectOrRelationshipAddRefRelations(testContext, ADMIN_USER, report.internal_id, input, ABSTRACT_STIX_CORE_OBJECT);

    expect(await manual(report.internal_id, inferredMalware.internal_id, RELATION_OBJECT)).toHaveLength(1);
    expect(await manual(report.internal_id, newMalware.internal_id, RELATION_OBJECT)).toHaveLength(1);
    const updates = await updatesSince(start, report.internal_id);
    expect(updates).toHaveLength(1);
    expect([...updates[0].data.object_refs].sort()).toEqual([inferredMalware.standard_id, newMalware.standard_id].sort());
    const added = updates[0].context.changes.flatMap((c: any) => c.changes_added ?? []);
    expect(added.map((a: any) => a.raw).sort()).toEqual([inferredMalware.internal_id, newMalware.internal_id].sort());

    // Adding them again changes nothing: they are all manual now
    await stixObjectOrRelationshipAddRefRelations(testContext, ADMIN_USER, report.internal_id, input, ABSTRACT_STIX_CORE_OBJECT);
    expect(await updatesSince(start, report.internal_id)).toHaveLength(1);
  });

  it('RFC-OCTI-0043/TST-004 keeps the manual ref when the inference is retracted', async () => {
    const malware = await createMalware('retracted marking');
    await infer(malware.internal_id, greenId, RELATION_OBJECT_MARKING);
    await addRef(malware.internal_id, greenId, RELATION_OBJECT_MARKING);
    const [inferredRelation] = await inferred(malware.internal_id, greenId, RELATION_OBJECT_MARKING);
    const start = await lastEventId();

    await deleteInferredRuleElement('attribution_use', inferredRelation as any, [malware.internal_id, greenId], []);

    expect(await inferred(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(0);
    expect(await manual(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(1);
    expect(await loadedRefIds(malware.internal_id, 'objectMarking')).toEqual([greenId]);
    expect(await updatesSince(start, malware.internal_id)).toHaveLength(0);
  });

  it('RFC-OCTI-0043/TST-005 records an inferred object added in a draft in the draft changes', async () => {
    const malware = await createMalware('draft inferred object');
    const report = await createReport('draft inferred report');
    await infer(report.internal_id, malware.internal_id, RELATION_OBJECT);
    const draft = await addDraftWorkspace(testContext, ADMIN_USER, { name: `inferred ref draft ${suffix}` });
    draftIds.push(draft.id);
    const draftContext = { ...executionContext('testing', ADMIN_USER), draft_context: draft.id };

    await addRef(report.internal_id, malware.internal_id, RELATION_OBJECT, draftContext);

    const inDraft = await internalLoadById<BasicStoreBase>(draftContext, ADMIN_USER, report.internal_id) as any;
    const patch = JSON.parse(inDraft.draft_change.draft_updates_patch);
    expect(patch.objects.added_value).toEqual([malware.standard_id]);
    // Reverting the draft must not leave the inferred object as a manual one
    expect(patch.objects.initial_value).toEqual([]);
  });

  // handleMarkingOperations turns the add of a higher ranked marking into a replace
  it('RFC-OCTI-0043/TST-006 publishes the replace when the added marking outranks a manual one', async () => {
    const malware = await createMalware('marking upgrade', [greenId]);
    await infer(malware.internal_id, redId, RELATION_OBJECT_MARKING);
    const start = await lastEventId();

    await addRef(malware.internal_id, redId, RELATION_OBJECT_MARKING);

    expect(await manual(malware.internal_id, redId, RELATION_OBJECT_MARKING)).toHaveLength(1);
    expect(await manual(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(0);
    expect(await updatesSince(start, malware.internal_id)).toHaveLength(1);
  });
  it('RFC-OCTI-0043/TST-007 only reports the new marking when added together with an inferred one', async () => {
    const papId = generateStandardId(ENTITY_TYPE_MARKING_DEFINITION, { definition_type: 'PAP', definition: 'PAP:GREEN' });
    const pap = await internalLoadById<BasicStoreBase>(testContext, ADMIN_USER, papId);
    const malware = await createMalware('mixed marking');
    await infer(malware.internal_id, greenId, RELATION_OBJECT_MARKING);
    const start = await lastEventId();

    const input = { toIds: [greenId, pap.internal_id], relationship_type: RELATION_OBJECT_MARKING };
    await stixObjectOrRelationshipAddRefRelations(testContext, ADMIN_USER, malware.internal_id, input, ABSTRACT_STIX_CORE_OBJECT);

    expect(await manual(malware.internal_id, greenId, RELATION_OBJECT_MARKING)).toHaveLength(1);
    expect(await manual(malware.internal_id, pap.internal_id, RELATION_OBJECT_MARKING)).toHaveLength(1);
    const updates = await updatesSince(start, malware.internal_id);
    expect(updates).toHaveLength(1);
    const added = updates[0].context.changes.flatMap((c: any) => c.changes_added ?? []);
    expect(added.map((a: any) => a.raw)).toEqual([pap.internal_id]);
  });
});
