import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createEntity, createRelation, deleteElementById } from '../../../src/database/middleware';
import { elFlushSequencerWrites, elRefreshIndices } from '../../../src/database/engine';
import { fullRelationsList, storeLoadById } from '../../../src/database/middleware-loader';
import { ES_INDEX_PREFIX } from '../../../src/database/utils';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { RELATION_CREATED_BY, RELATION_OBJECT_LABEL } from '../../../src/schema/stixRefRelationship';
import { SEQUENCER_CONCURRENT_APPLY_KEY, SEQUENCER_REF_CHANGE_IN_BATCH_ERROR, SEQUENCER_UPSERT_BASIS_KEY } from '../../../src/config/errors';
import { claimElement, clearClaims, releaseClaims } from '../../../src/database/sequencer/sequencer-apply-claims';
import { SequencerWriteBuffer, setCurrentWriteBuffer, wroteSince } from '../../../src/database/sequencer/sequencer-write-buffer';
import { sequencerIdentityMap } from '../../../src/database/sequencer/sequencer-identity-map';
import { SEQUENCER_CONFIG } from '../../../src/database/sequencer/sequencer-config';
import type { AuthContext } from '../../../src/types/user';

// task 0050: two upserts of one target in one batch, the second replacing the created-by the first wrote. The batch buffers
// the relation the first one creates (sequencer-write-buffer.ts: index calls buffered, deletes direct) and the replace reads
// the current relations from the search engine: without a guard the buffered relation is never deleted (2 created-by).
// The batch is played as the loop runs it: the identity map serves the bases, each apply result is ingested as written.

const applyingContext = (basisSink?: Map<string, object>, extra: Record<string, unknown> = {}): AuthContext => ({
  ...testContext,
  ...extra,
  sequencer: { scope: 'applying', resolutions: sequencerIdentityMap, basisSink },
} as AuthContext);

describe('Sequencer chain: a step replacing a ref written by the previous step of the batch (task 0050)', () => {
  const created: { id: string; type: string }[] = [];
  const savedMode = SEQUENCER_CONFIG.mode;
  const savedChainCreations = SEQUENCER_CONFIG.chainCreations;

  // the identity map serves the bases in batch mode only, the mode of the ingestion loop
  beforeAll(() => {
    SEQUENCER_CONFIG.mode = 'batch';
  });
  afterAll(() => {
    SEQUENCER_CONFIG.mode = savedMode;
    SEQUENCER_CONFIG.chainCreations = savedChainCreations;
  });
  afterEach(async () => {
    sequencerIdentityMap.clearWritten();
    sequencerIdentityMap.evict(created.map(({ id }) => id));
    for (const { id, type } of created.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, type).catch(() => {});
    }
    created.length = 0;
  });

  const author = async (name: string) => {
    const organization = await createEntity(testContext, ADMIN_USER, { name }, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    created.push({ id: organization.internal_id, type: ENTITY_TYPE_IDENTITY_ORGANIZATION });
    return organization;
  };

  // One batch: the upserts apply in order under one write buffer, each result ingested as the loop does (read-your-writes
  // basis of the next step), the buffer flushed at the end; the outcome of each step is returned. withRefs: whether the
  // result is the next basis, as when the batch pre-loaded the target with its refs (the loop: hasWithRefs). headBasis: the
  // first step heads a chain and hands its basis (the loop: basisForNext, chain_creations). An element counts as written
  // in the batch when its apply buffered writes (the loop: writeCount before and after). extra: context fields of the
  // applies (a synchronized upsert)
  const oneBatch = async (inputs: Record<string, unknown>[], withRefs: (element: any) => boolean = () => true, headBasis = false, extra: Record<string, unknown> = {}) => {
    const writes = new SequencerWriteBuffer();
    const outcomes: { error?: any; buffered: number }[] = [];
    sequencerIdentityMap.beginBatch(Date.now());
    setCurrentWriteBuffer(writes);
    try {
      for (const [index, input] of inputs.entries()) {
        try {
          const basisSink = headBasis && index === 0 ? new Map<string, object>() : undefined;
          const before = writes.writeCount();
          const element = await createEntity(applyingContext(basisSink, extra), ADMIN_USER, input, ENTITY_TYPE_MALWARE);
          sequencerIdentityMap.ingestWritten(element, withRefs(element), basisSink?.get(element.internal_id), wroteSince(writes, before));
          outcomes.push({ buffered: writes.indexCalls.length + writes.updateOps.length + writes.events.length });
        } catch (error) {
          outcomes.push({ error, buffered: writes.indexCalls.length + writes.updateOps.length + writes.events.length });
        }
      }
    } finally {
      setCurrentWriteBuffer(null);
    }
    await elFlushSequencerWrites(testContext, ADMIN_USER, writes);
    sequencerIdentityMap.clearWritten();
    await elRefreshIndices([`${ES_INDEX_PREFIX}*`]);
    return outcomes;
  };

  it('should refuse a replacement of a ref the batch wrote, before any write, and apply it in the next batch', async () => {
    const first = await author('CHAIN_REF_AUTHOR_FIRST');
    const second = await author('CHAIN_REF_AUTHOR_SECOND');
    const third = await author('CHAIN_REF_AUTHOR_THIRD');
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'CHAIN_REF_MALWARE', createdBy: first.internal_id, confidence: 10 }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const names = new Map([first, second, third].map((organization) => [organization.internal_id, organization.name]));
    const authors = async () => {
      const relations = await fullRelationsList(testContext, ADMIN_USER, RELATION_CREATED_BY, { fromId: malware.internal_id, baseData: true }) as { toId: string }[];
      return relations.map((relation) => names.get(relation.toId) ?? relation.toId).sort();
    };
    expect(await authors()).toEqual([first.name]);
    const [secondStep, thirdStep] = await oneBatch([
      { name: 'CHAIN_REF_MALWARE', createdBy: second.internal_id, confidence: 50 },
      { name: 'CHAIN_REF_MALWARE', createdBy: third.internal_id, confidence: 90 },
    ]);
    expect(secondStep.error).toBeUndefined();
    expect(thirdStep.error?.extensions?.code, 'the replacement of the buffered ref is refused').toEqual(SEQUENCER_REF_CHANGE_IN_BATCH_ERROR);
    expect(thirdStep.buffered, 'nothing buffered by the refused step').toEqual(secondStep.buffered);
    expect(await authors()).toEqual([second.name]);
    // the refused intent applies from its lane in a later batch, the element not written there yet
    const [replay] = await oneBatch([{ name: 'CHAIN_REF_MALWARE', createdBy: third.internal_id, confidence: 90 }]);
    expect(replay.error).toBeUndefined();
    expect(await authors()).toEqual([third.name]);
  });

  // A no-op upsert buffers nothing: the element stays readable from the search engine, a later ref change of the batch
  // is not refused
  it('should apply in the batch a ref replacement behind a no-op upsert of the element', async () => {
    const first = await author('CHAIN_NOOP_AUTHOR_FIRST');
    const second = await author('CHAIN_NOOP_AUTHOR_SECOND');
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'CHAIN_NOOP_MALWARE', createdBy: first.internal_id, confidence: 10 }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const names = new Map([first, second].map((organization) => [organization.internal_id, organization.name]));
    const authors = async () => {
      const relations = await fullRelationsList(testContext, ADMIN_USER, RELATION_CREATED_BY, { fromId: malware.internal_id, baseData: true }) as { toId: string }[];
      return relations.map((relation) => names.get(relation.toId) ?? relation.toId).sort();
    };
    const [noop, replace] = await oneBatch([
      { name: 'CHAIN_NOOP_MALWARE', createdBy: first.internal_id, confidence: 10 },
      { name: 'CHAIN_NOOP_MALWARE', createdBy: second.internal_id, confidence: 90 },
    ]);
    expect(noop.error).toBeUndefined();
    expect(noop.buffered, 'the no-op buffered nothing').toEqual(0);
    expect(replace.error, 'the replacement behind a no-op applies in the batch').toBeUndefined();
    expect(await authors()).toEqual([second.name]);
  });

  // A synchronized upsert replaces a multiple ref whole (the REPLACE branch): refused once the batch wrote the element,
  // not when the replacement changes nothing
  it('should refuse a synchronized replacement of the labels the batch wrote, and apply one that changes nothing', async () => {
    const label = async (value: string) => {
      const element = await createEntity(testContext, ADMIN_USER, { value }, ENTITY_TYPE_LABEL);
      created.push({ id: element.internal_id, type: ENTITY_TYPE_LABEL });
      return element;
    };
    const kept = await label('sync-replace-kept');
    const added = await label('sync-replace-added');
    const other = await label('sync-replace-other');
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'SYNC_REPLACE_MALWARE', objectLabel: [kept.internal_id] }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const values = new Map([kept, added, other].map((element) => [element.internal_id, element.value]));
    const labels = async () => {
      const relations = await fullRelationsList(testContext, ADMIN_USER, RELATION_OBJECT_LABEL, { fromId: malware.internal_id, baseData: true }) as { toId: string }[];
      return relations.map((relation) => values.get(relation.toId) ?? relation.toId).sort();
    };
    const [write, replace] = await oneBatch([
      { name: 'SYNC_REPLACE_MALWARE', objectLabel: [kept.internal_id, added.internal_id] },
      { name: 'SYNC_REPLACE_MALWARE', objectLabel: [other.internal_id] },
    ], () => true, false, { synchronizedUpsert: true });
    expect(write.error).toBeUndefined();
    expect(replace.error?.extensions?.code, 'the replacement of the buffered labels is refused').toEqual(SEQUENCER_REF_CHANGE_IN_BATCH_ERROR);
    expect(await labels()).toEqual([added.value, kept.value]);
    const [same, unchanged] = await oneBatch([
      { name: 'SYNC_REPLACE_MALWARE', objectLabel: [kept.internal_id, other.internal_id] },
      { name: 'SYNC_REPLACE_MALWARE', objectLabel: [kept.internal_id, other.internal_id] },
    ], () => true, false, { synchronizedUpsert: true });
    expect(same.error).toBeUndefined();
    expect(unchanged.error, 'a replacement equal to the basis is not refused').toBeUndefined();
    expect(await labels()).toEqual([kept.value, other.value]);
  });

  // A target found at apply time and not pre-loaded with its refs, its first upsert handing no basis (two keys meeting on
  // one element): the first upsert is ingested bare, the second reads its basis through the loader, whose labels come from
  // the search engine (they override the map's copy when the element had one before the batch) and miss the label the
  // first one buffered: without the guard it is written twice. The guard is behind chain_creations.
  it('should refuse an upsert whose basis would be read from the search engine, and apply it in the next batch', async () => {
    SEQUENCER_CONFIG.chainCreations = true;
    const label = async (value: string) => {
      const element = await createEntity(testContext, ADMIN_USER, { value }, ENTITY_TYPE_LABEL);
      created.push({ id: element.internal_id, type: ENTITY_TYPE_LABEL });
      return element;
    };
    const existing = await label('stale-basis-existing');
    const first = await label('stale-basis-first');
    const second = await label('stale-basis-second');
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'STALE_BASIS_MALWARE', objectLabel: [existing.internal_id] }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const values = new Map([existing, first, second].map((element) => [element.internal_id, element.value]));
    const labels = async () => {
      const relations = await fullRelationsList(testContext, ADMIN_USER, RELATION_OBJECT_LABEL, { fromId: malware.internal_id, baseData: true }) as { toId: string }[];
      return relations.map((relation) => values.get(relation.toId) ?? relation.toId).sort();
    };
    const loopIngest = (element: any) => sequencerIdentityMap.hasWithRefs(element.internal_id);
    const [firstStep, secondStep] = await oneBatch([
      { name: 'STALE_BASIS_MALWARE', objectLabel: [first.internal_id] },
      { name: 'STALE_BASIS_MALWARE', objectLabel: [first.internal_id, second.internal_id] },
    ], loopIngest);
    expect(firstStep.error).toBeUndefined();
    expect(secondStep.error?.extensions?.code, 'the upsert on a basis missing from the map is refused').toEqual(SEQUENCER_REF_CHANGE_IN_BATCH_ERROR);
    expect(secondStep.error?.extensions?.data?.key).toEqual(SEQUENCER_UPSERT_BASIS_KEY);
    expect(secondStep.buffered, 'nothing buffered by the refused step').toEqual(firstStep.buffered);
    expect(await labels()).toEqual([existing.value, first.value]);
    // the refused intent applies from its lane in a later batch, each label once
    const [again] = await oneBatch([{ name: 'STALE_BASIS_MALWARE', objectLabel: [first.internal_id, second.internal_id] }], loopIngest);
    expect(again.error).toBeUndefined();
    expect(await labels()).toEqual([existing.value, first.value, second.value]);
  });

  // The same target heading a chain: its upsert, read with its refs from the search engine before any write of the batch,
  // hands its result as the next step's basis. The second step applies in the batch, each label once.
  it('should apply in the batch the step behind a chain head that upserted a target not pre-loaded with its refs', async () => {
    SEQUENCER_CONFIG.chainCreations = true;
    const label = async (value: string) => {
      const element = await createEntity(testContext, ADMIN_USER, { value }, ENTITY_TYPE_LABEL);
      created.push({ id: element.internal_id, type: ENTITY_TYPE_LABEL });
      return element;
    };
    const existing = await label('head-basis-existing');
    const first = await label('head-basis-first');
    const second = await label('head-basis-second');
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'HEAD_BASIS_MALWARE', objectLabel: [existing.internal_id] }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const values = new Map([existing, first, second].map((element) => [element.internal_id, element.value]));
    const labels = async () => {
      const relations = await fullRelationsList(testContext, ADMIN_USER, RELATION_OBJECT_LABEL, { fromId: malware.internal_id, baseData: true }) as { toId: string }[];
      return relations.map((relation) => values.get(relation.toId) ?? relation.toId).sort();
    };
    const loopIngest = (element: any) => sequencerIdentityMap.hasWithRefs(element.internal_id);
    const [firstStep, secondStep] = await oneBatch([
      { name: 'HEAD_BASIS_MALWARE', objectLabel: [first.internal_id] },
      { name: 'HEAD_BASIS_MALWARE', objectLabel: [first.internal_id, second.internal_id] },
    ], loopIngest, true);
    expect(firstStep.error).toBeUndefined();
    expect(secondStep.error, 'the step behind the head applies in the batch').toBeUndefined();
    expect(await labels()).toEqual([existing.value, first.value, second.value]);
  });

  // The guard is behind chain_creations: the default path applies the same batch as before (its known gap)
  it('should not refuse the upsert on a basis missing from the map with chain_creations off', async () => {
    SEQUENCER_CONFIG.chainCreations = false;
    const label = await createEntity(testContext, ADMIN_USER, { value: 'stale-basis-off' }, ENTITY_TYPE_LABEL);
    created.push({ id: label.internal_id, type: ENTITY_TYPE_LABEL });
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'STALE_BASIS_OFF_MALWARE' }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const loopIngest = (element: any) => sequencerIdentityMap.hasWithRefs(element.internal_id);
    const [firstStep, secondStep] = await oneBatch([
      { name: 'STALE_BASIS_OFF_MALWARE', description: 'first' },
      { name: 'STALE_BASIS_OFF_MALWARE', objectLabel: [label.internal_id] },
    ], loopIngest);
    expect(firstStep.error).toBeUndefined();
    expect(secondStep.error).toBeUndefined();
  });

  // A chain head hands its upsert result as a basis for an entity only: a relationship upsert may run on an element
  // loaded without its refs
  it('should hand the upsert basis of an entity, never of a relationship', async () => {
    SEQUENCER_CONFIG.chainCreations = true;
    const from = await createEntity(testContext, ADMIN_USER, { name: 'BASIS_REL_FROM' }, ENTITY_TYPE_MALWARE);
    created.push({ id: from.internal_id, type: ENTITY_TYPE_MALWARE });
    const to = await createEntity(testContext, ADMIN_USER, { name: 'BASIS_REL_TO' }, ENTITY_TYPE_MALWARE);
    created.push({ id: to.internal_id, type: ENTITY_TYPE_MALWARE });
    const input = { fromId: from.internal_id, toId: to.internal_id, relationship_type: 'related-to' };
    const relation = await createRelation(testContext, ADMIN_USER, input);
    created.push({ id: relation.internal_id, type: 'related-to' });
    await elRefreshIndices([`${ES_INDEX_PREFIX}*`]);
    const relationSink = new Map<string, object>();
    const upserted = await createRelation(applyingContext(relationSink), ADMIN_USER, input);
    expect(upserted.internal_id).toEqual(relation.internal_id);
    expect(relationSink.has(relation.internal_id), 'no basis for a relationship').toBe(false);
    const entitySink = new Map<string, object>();
    await createEntity(applyingContext(entitySink), ADMIN_USER, { name: 'BASIS_REL_FROM', description: 'upserted' }, ENTITY_TYPE_MALWARE);
    expect(entitySink.has(from.internal_id), 'the entity hands its basis').toBe(true);
  });

  // Two applies of one level meeting on one element (found at apply time under two keys): the second is refused before
  // any write while the first runs, and applies once it is settled. An apply is known by its strip sink.
  it('should refuse the upsert of an element another running apply holds, and apply it once released', async () => {
    const malware = await createEntity(testContext, ADMIN_USER, { name: 'CLAIMED_MALWARE' }, ENTITY_TYPE_MALWARE);
    created.push({ id: malware.internal_id, type: ENTITY_TYPE_MALWARE });
    const running: object[] = [];
    const applyOf = (stripSink: object[]) => ({ ...testContext, sequencer: { scope: 'applying', resolutions: sequencerIdentityMap, stripSink } } as AuthContext);
    const writes = new SequencerWriteBuffer();
    sequencerIdentityMap.beginBatch(Date.now());
    setCurrentWriteBuffer(writes);
    try {
      expect(claimElement(running, malware.internal_id)).toBe(true);
      const other: object[] = [];
      const refused = await createEntity(applyOf(other), ADMIN_USER, { name: 'CLAIMED_MALWARE', description: 'second' }, ENTITY_TYPE_MALWARE)
        .then(() => undefined, (error) => error);
      expect(refused?.extensions?.code).toEqual(SEQUENCER_REF_CHANGE_IN_BATCH_ERROR);
      expect(refused?.extensions?.data?.key).toEqual(SEQUENCER_CONCURRENT_APPLY_KEY);
      expect(writes.writeCount(), 'nothing buffered by the refused apply').toEqual(0);
      // the apply holding it goes on
      const own = await createEntity(applyOf(running), ADMIN_USER, { name: 'CLAIMED_MALWARE', description: 'first' }, ENTITY_TYPE_MALWARE);
      expect(own.description).toEqual('first');
      releaseClaims(running);
      expect(claimElement(other, malware.internal_id)).toBe(true);
    } finally {
      setCurrentWriteBuffer(null);
      clearClaims();
    }
    await elFlushSequencerWrites(testContext, ADMIN_USER, writes);
    sequencerIdentityMap.clearWritten();
    await elRefreshIndices([`${ES_INDEX_PREFIX}*`]);
  });

  // The other claim sites: an upsert of the entity found by its standard id among several (upsertElement), and the merge
  // a creation does when its stix id names another entity (both merged entities claimed before the merge). Each refusal
  // is thrown where its caller holds it: none may reject a promise nobody holds yet (unhandled rejection) while the
  // caller's finally awaits its unlock. written: elements an earlier apply of the batch wrote (no basis left in the map).
  const refusedWhileHeld = async (heldIds: string[], input: Record<string, unknown>, written: string[] = []) => {
    const running: object[] = [];
    const writes = new SequencerWriteBuffer();
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    sequencerIdentityMap.beginBatch(Date.now());
    written.forEach((id) => sequencerIdentityMap.markWrittenInBatch(id));
    setCurrentWriteBuffer(writes);
    process.on('unhandledRejection', onUnhandled);
    try {
      heldIds.forEach((id) => expect(claimElement(running, id)).toBe(true));
      const context = { ...testContext, sequencer: { scope: 'applying', resolutions: sequencerIdentityMap, stripSink: [] } } as AuthContext;
      const refused = await createEntity(context, ADMIN_USER, input, ENTITY_TYPE_MALWARE).then(() => undefined, (error) => error);
      await new Promise((resolve) => {
        setTimeout(resolve, 50);
      });
      expect(unhandled, 'no unhandled rejection').toEqual([]);
      return { refused, buffered: writes.writeCount() };
    } finally {
      process.off('unhandledRejection', onUnhandled);
      setCurrentWriteBuffer(null);
      clearClaims();
      sequencerIdentityMap.clearWritten();
    }
  };

  it('should refuse the upsert of the entity found by its standard id among several while another apply holds it', async () => {
    const target = await createEntity(testContext, ADMIN_USER, { name: 'CLAIMED_STANDARD' }, ENTITY_TYPE_MALWARE);
    const other = await createEntity(testContext, ADMIN_USER, { name: 'CLAIMED_ALIAS' }, ENTITY_TYPE_MALWARE);
    created.push({ id: target.internal_id, type: ENTITY_TYPE_MALWARE }, { id: other.internal_id, type: ENTITY_TYPE_MALWARE });
    const { refused, buffered } = await refusedWhileHeld([target.internal_id], { name: 'CLAIMED_STANDARD', aliases: ['CLAIMED_ALIAS'], description: 'second' });
    expect(refused?.extensions?.data?.key).toEqual(SEQUENCER_CONCURRENT_APPLY_KEY);
    expect(refused?.extensions?.data?.id).toEqual(target.internal_id);
    expect(buffered, 'nothing buffered by the refused apply').toEqual(0);
  });

  it('should refuse the merge of a creation while another apply holds one of the merged entities, before merging', async () => {
    const target = await createEntity(testContext, ADMIN_USER, { name: 'MERGE_STANDARD' }, ENTITY_TYPE_MALWARE);
    const source = await createEntity(testContext, ADMIN_USER, { name: 'MERGE_SOURCE' }, ENTITY_TYPE_MALWARE);
    created.push({ id: target.internal_id, type: ENTITY_TYPE_MALWARE }, { id: source.internal_id, type: ENTITY_TYPE_MALWARE });
    const input = { name: 'MERGE_STANDARD', aliases: ['MERGE_SOURCE'], stix_id: source.standard_id };
    const { refused, buffered } = await refusedWhileHeld([source.internal_id], input);
    expect(refused?.extensions?.data?.key).toEqual(SEQUENCER_CONCURRENT_APPLY_KEY);
    expect(refused?.extensions?.data?.id).toEqual(source.internal_id);
    expect(buffered).toEqual(0);
    expect((await storeLoadById(testContext, ADMIN_USER, source.internal_id, ENTITY_TYPE_MALWARE))?.internal_id, 'not merged').toEqual(source.internal_id);
  });

  it('should refuse the forced merge (update) of a creation while another apply holds one of the merged entities, before merging', async () => {
    const first = await createEntity(testContext, ADMIN_USER, { name: 'FORCED_FIRST' }, ENTITY_TYPE_MALWARE);
    const second = await createEntity(testContext, ADMIN_USER, { name: 'FORCED_SECOND' }, ENTITY_TYPE_MALWARE);
    created.push({ id: first.internal_id, type: ENTITY_TYPE_MALWARE }, { id: second.internal_id, type: ENTITY_TYPE_MALWARE });
    const input = { name: 'FORCED_NEW', aliases: ['FORCED_FIRST', 'FORCED_SECOND'], update: true };
    const { refused, buffered } = await refusedWhileHeld([second.internal_id], input);
    expect(refused?.extensions?.data?.key).toEqual(SEQUENCER_CONCURRENT_APPLY_KEY);
    expect(refused?.extensions?.data?.id).toEqual(second.internal_id);
    expect(buffered).toEqual(0);
    const kept = await Promise.all([first, second].map(({ internal_id }) => storeLoadById(testContext, ADMIN_USER, internal_id, ENTITY_TYPE_MALWARE)));
    expect(kept.map((element) => element?.internal_id), 'not merged').toEqual([first.internal_id, second.internal_id]);
  });

  it('should refuse the upsert of the target picked among several found by aliases while another apply holds it', async () => {
    const first = await createEntity(testContext, ADMIN_USER, { name: 'PICKED_FIRST' }, ENTITY_TYPE_MALWARE);
    const second = await createEntity(testContext, ADMIN_USER, { name: 'PICKED_SECOND' }, ENTITY_TYPE_MALWARE);
    created.push({ id: first.internal_id, type: ENTITY_TYPE_MALWARE }, { id: second.internal_id, type: ENTITY_TYPE_MALWARE });
    // neither is found by the standard id of the input, no merge asked: one of them is picked and upserted
    const { refused, buffered } = await refusedWhileHeld([first.internal_id, second.internal_id], { name: 'PICKED_NEW', aliases: ['PICKED_FIRST', 'PICKED_SECOND'] });
    expect(refused?.extensions?.data?.key).toEqual(SEQUENCER_CONCURRENT_APPLY_KEY);
    expect([first.internal_id, second.internal_id]).toContain(refused?.extensions?.data?.id);
    expect(buffered).toEqual(0);
  });

  it('should refuse the upsert after a forced merge when an earlier apply of the batch wrote the target', async () => {
    const first = await createEntity(testContext, ADMIN_USER, { name: 'STALE_FIRST' }, ENTITY_TYPE_MALWARE);
    const second = await createEntity(testContext, ADMIN_USER, { name: 'STALE_SECOND' }, ENTITY_TYPE_MALWARE);
    created.push({ id: first.internal_id, type: ENTITY_TYPE_MALWARE }, { id: second.internal_id, type: ENTITY_TYPE_MALWARE });
    const input = { name: 'STALE_NEW', aliases: ['STALE_FIRST', 'STALE_SECOND'], update: true };
    // the merge itself writes directly: the upsert behind it is the one refused, the intent replays on the merged element
    const { refused } = await refusedWhileHeld([], input, [first.internal_id, second.internal_id]);
    expect(refused?.extensions?.code).toEqual(SEQUENCER_REF_CHANGE_IN_BATCH_ERROR);
    expect(refused?.extensions?.data?.key).toEqual(SEQUENCER_UPSERT_BASIS_KEY);
  });
});
