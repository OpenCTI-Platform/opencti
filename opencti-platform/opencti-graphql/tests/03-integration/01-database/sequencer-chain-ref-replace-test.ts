import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createEntity, deleteElementById } from '../../../src/database/middleware';
import { elFlushSequencerWrites, elRefreshIndices } from '../../../src/database/engine';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { ES_INDEX_PREFIX } from '../../../src/database/utils';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { RELATION_CREATED_BY, RELATION_OBJECT_LABEL } from '../../../src/schema/stixRefRelationship';
import { SEQUENCER_REF_CHANGE_IN_BATCH_ERROR, SEQUENCER_UPSERT_BASIS_KEY } from '../../../src/config/errors';
import { SequencerWriteBuffer, setCurrentWriteBuffer } from '../../../src/database/sequencer/sequencer-write-buffer';
import { sequencerIdentityMap } from '../../../src/database/sequencer/sequencer-identity-map';
import { SEQUENCER_CONFIG } from '../../../src/database/sequencer/sequencer-config';
import type { AuthContext } from '../../../src/types/user';

// task 0050: two upserts of one target in one batch, the second replacing the created-by the first wrote. The batch buffers
// the relation the first one creates (sequencer-write-buffer.ts: index calls buffered, deletes direct) and the replace reads
// the current relations from the search engine: without a guard the buffered relation is never deleted (2 created-by).
// The batch is played as the loop runs it: the identity map serves the bases, each apply result is ingested as written.

const applyingContext = (basisSink?: Map<string, object>): AuthContext => ({ ...testContext, sequencer: { scope: 'applying', resolutions: sequencerIdentityMap, basisSink } } as AuthContext);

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
  // first step heads a chain and hands its basis (the loop: basisForNext, chain_creations)
  const oneBatch = async (inputs: Record<string, unknown>[], withRefs: (element: any) => boolean = () => true, headBasis = false) => {
    const writes = new SequencerWriteBuffer();
    const outcomes: { error?: any; buffered: number }[] = [];
    sequencerIdentityMap.beginBatch(Date.now());
    setCurrentWriteBuffer(writes);
    try {
      for (const [index, input] of inputs.entries()) {
        try {
          const basisSink = headBasis && index === 0 ? new Map<string, object>() : undefined;
          const element = await createEntity(applyingContext(basisSink), ADMIN_USER, input, ENTITY_TYPE_MALWARE);
          sequencerIdentityMap.ingestWritten(element, withRefs(element), basisSink?.get(element.internal_id));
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
    // the refused intent applies from its lane in a later batch
    await oneBatch([{ name: 'CHAIN_REF_MALWARE', createdBy: third.internal_id, confidence: 90 }]);
    expect(await authors()).toEqual([third.name]);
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
});
