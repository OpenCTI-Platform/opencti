import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import * as R from 'ramda';
import { createEntity, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { fullRelationsList } from '../../../src/database/middleware-loader';
import { ABSTRACT_STIX_REF_RELATIONSHIP } from '../../../src/schema/general';
import { sequencerIdentityMap } from '../../../src/database/sequencer/sequencer-identity-map';
import { SEQUENCER_CONFIG } from '../../../src/database/sequencer/sequencer-config';
import { elFlushSequencerWrites, elRefreshIndices } from '../../../src/database/engine';
import { ES_INDEX_PREFIX } from '../../../src/database/utils';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { MARKING_TLP_CLEAR, MARKING_TLP_GREEN } from '../../../src/schema/identifier';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_EXTERNAL_REFERENCE, ENTITY_TYPE_KILL_CHAIN_PHASE, ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_INDICATOR } from '../../../src/modules/indicator/indicator-types';
import { ENTITY_IPV4_ADDR } from '../../../src/schema/stixCyberObservable';
import { schemaRelationsRefDefinition } from '../../../src/schema/schema-relationsRef';
import { SequencerWriteBuffer, setCurrentWriteBuffer } from '../../../src/database/sequencer/sequencer-write-buffer';
import type { AuthContext } from '../../../src/types/user';

// task 0050 chain on a creation head: the creation hands the loop a with-refs basis built from what it wrote, so a later
// apply of the same batch diffs against it while the writes are still buffered. It must read like the basis the search
// engine gives once the batch is committed (storeLoadByIdWithRefs). Compared on what the upsert diff reads: the element
// attributes and, per ref, the targets and their relation ids. Left out, each for its reason (EXCLUDED below).

// Fields the creation cannot know: rewritten on the element when the batch commits
const EXCLUDED = new Set([
  // set at commit on the element by the denormalization side-write of its ref relationships (engine.ts, time of the
  // write); the upsert diff does not read them (upsert-utils.js aligns x_opencti_modified_at and the i_attributes dates)
  'updated_at',
  'modified',
  'refreshed_at',
]);
const isDenormalized = (key: string) => key.startsWith('rel_'); // denormalized ref ids, written at indexing (flush)

const refIds = (value: any): string[] => (Array.isArray(value) ? value : [value]).filter(Boolean).map((v: any) => (typeof v === 'string' ? v : v.internal_id)).sort();
const relationIds = (value: any): string[] => (Array.isArray(value) ? value : [value]).filter(Boolean).map((v: any) => v.i_relation?.internal_id).sort();

const differences = (basis: Record<string, any>, stored: Record<string, any>) => {
  const refs = schemaRelationsRefDefinition.getRelationsRef(stored.entity_type);
  const refKeys = new Set(refs.flatMap((ref) => [ref.name, ref.databaseName]));
  const keys = R.uniq([...Object.keys(basis), ...Object.keys(stored)]).filter((key) => !EXCLUDED.has(key) && !isDenormalized(key));
  const found: { key: string; basis: unknown; stored: unknown }[] = [];
  keys.forEach((key) => {
    if (key === '_index') {
      // the creation knows the write alias, the read gives the concrete index behind it: an update of the same batch
      // through the alias lands in the write index, where the creation just indexed the element
      if (!(basis[key] === stored[key] || String(stored[key]).startsWith(`${basis[key]}-`))) found.push({ key, basis: basis[key], stored: stored[key] });
    } else if (refKeys.has(key)) {
      const isInputKey = refs.some((ref) => ref.name === key);
      const [b, s] = isInputKey ? [[refIds(basis[key]), relationIds(basis[key])], [refIds(stored[key]), relationIds(stored[key])]] : [refIds(basis[key]), refIds(stored[key])];
      if (!R.equals(b, s)) found.push({ key, basis: b, stored: s });
    } else if (!R.equals(basis[key], stored[key])) {
      found.push({ key, basis: basis[key], stored: stored[key] });
    }
  });
  return found;
};

describe('Sequencer creation basis: what a creation hands the loop reads like the committed element (task 0050)', () => {
  const created: { id: string; type: string }[] = [];

  afterEach(async () => {
    for (const { id, type } of created.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, type).catch(() => {});
    }
    created.length = 0;
  });

  const direct = async (input: Record<string, unknown>, type: string) => {
    const element = await createEntity(testContext, ADMIN_USER, input, type);
    created.push({ id: element.internal_id, type });
    return element;
  };

  // One batch creating the element: its basis taken from the sink, the buffer flushed, the element read back
  const createdInBatch = async (input: Record<string, unknown>, type: string) => {
    const creationBasisSink = new Map<string, object>();
    const context = { ...testContext, sequencer: { scope: 'applying', creationBasisSink } } as AuthContext;
    const writes = new SequencerWriteBuffer();
    setCurrentWriteBuffer(writes);
    let element;
    try {
      element = await createEntity(context, ADMIN_USER, input, type);
    } finally {
      setCurrentWriteBuffer(null);
    }
    created.push({ id: element.internal_id, type });
    await elFlushSequencerWrites(testContext, ADMIN_USER, writes);
    await elRefreshIndices([`${ES_INDEX_PREFIX}*`]);
    const stored = await storeLoadByIdWithRefs(testContext, ADMIN_USER, element.internal_id) as Record<string, any>;
    return { basis: creationBasisSink.get(element.internal_id) as Record<string, any>, stored };
  };

  it('should hand a basis matching the committed element, for an entity with every kind of ref', async () => {
    const author = await direct({ name: 'CREATION_BASIS_AUTHOR' }, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    const label = await direct({ value: 'creation-basis-label' }, ENTITY_TYPE_LABEL);
    const reference = await direct({ source_name: 'creation-basis', url: 'https://creation-basis.test/ref' }, ENTITY_TYPE_EXTERNAL_REFERENCE);
    const phase = await direct({ kill_chain_name: 'creation-basis', phase_name: 'phase' }, ENTITY_TYPE_KILL_CHAIN_PHASE);
    const { basis, stored } = await createdInBatch({
      name: 'CREATION_BASIS_MALWARE',
      createdBy: author.internal_id,
      objectMarking: [MARKING_TLP_GREEN, MARKING_TLP_CLEAR],
      objectLabel: [label.internal_id],
      externalReferences: [reference.internal_id],
      killChainPhases: [phase.internal_id],
    }, ENTITY_TYPE_MALWARE);
    expect(basis).toBeDefined();
    expect(differences(basis, stored)).toEqual([]);
  });

  it('should hand a basis matching the committed element, for an indicator, an observable and a report', async () => {
    const author = await direct({ name: 'CREATION_BASIS_AUTHOR_2' }, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    const indicator = await createdInBatch({
      name: 'creation-basis-indicator',
      pattern: "[ipv4-addr:value = '198.51.100.7']",
      pattern_type: 'stix',
      x_opencti_main_observable_type: ENTITY_IPV4_ADDR,
      createdBy: author.internal_id,
      objectMarking: [MARKING_TLP_GREEN],
    }, ENTITY_TYPE_INDICATOR);
    expect(differences(indicator.basis, indicator.stored)).toEqual([]);
    const observable = await createdInBatch({ value: '198.51.100.8', createdBy: author.internal_id, objectMarking: [MARKING_TLP_CLEAR] }, ENTITY_IPV4_ADDR);
    expect(differences(observable.basis, observable.stored)).toEqual([]);
    const report = await createdInBatch({
      name: 'CREATION_BASIS_REPORT',
      published: '2026-12-01T00:00:00.000Z',
      createdBy: author.internal_id,
      objects: [author.internal_id],
    }, ENTITY_TYPE_CONTAINER_REPORT);
    expect(differences(report.basis, report.stored)).toEqual([]);
  });
});

// The risk the creation basis must not reopen (plan 0009 s9.7.4): a later apply of the batch diffing against a basis without
// the creation's refs would add them again, and the add reads the search engine, blind to the buffered relations: every
// meta relation twice. Played as the loop runs a chain on a creation head: the identity map serves the bases, the creation
// is ingested with the basis it handed, the twin with its result.
describe('Sequencer chain on a creation head: a twin applied on the creation basis (task 0050)', () => {
  const created: { id: string; type: string }[] = [];
  const savedMode = SEQUENCER_CONFIG.mode;

  // the identity map serves the bases in batch mode only, the mode of the ingestion loop
  beforeAll(() => {
    SEQUENCER_CONFIG.mode = 'batch';
  });
  afterAll(() => {
    SEQUENCER_CONFIG.mode = savedMode;
  });
  afterEach(async () => {
    sequencerIdentityMap.clearWritten();
    sequencerIdentityMap.evict(created.map(({ id }) => id));
    for (const { id, type } of created.reverse()) {
      await deleteElementById(testContext, ADMIN_USER, id, type).catch(() => {});
    }
    created.length = 0;
  });

  const direct = async (input: Record<string, unknown>, type: string) => {
    const element = await createEntity(testContext, ADMIN_USER, input, type);
    created.push({ id: element.internal_id, type });
    return element;
  };

  // One batch: the creation, then the twins, each diffing against what the previous step left in the identity map
  const chainOnCreation = async (inputs: Record<string, unknown>[]) => {
    const writes = new SequencerWriteBuffer();
    const results: any[] = [];
    sequencerIdentityMap.beginBatch(Date.now());
    setCurrentWriteBuffer(writes);
    try {
      for (let i = 0; i < inputs.length; i += 1) {
        const creationBasisSink = new Map<string, object>();
        const context = { ...testContext, sequencer: { scope: 'applying', resolutions: sequencerIdentityMap, creationBasisSink } } as AuthContext;
        const element = await createEntity(context, ADMIN_USER, inputs[i], ENTITY_TYPE_MALWARE);
        sequencerIdentityMap.ingestWritten(element, i > 0, creationBasisSink.get(element.internal_id));
        results.push(element);
      }
    } finally {
      setCurrentWriteBuffer(null);
    }
    created.push({ id: results[0].internal_id, type: ENTITY_TYPE_MALWARE });
    await elFlushSequencerWrites(testContext, ADMIN_USER, writes);
    sequencerIdentityMap.clearWritten();
    await elRefreshIndices([`${ES_INDEX_PREFIX}*`]);
    return results;
  };

  // the ref relations of the element, by relationship type and target
  const refsOf = async (id: string) => {
    const relations = await fullRelationsList(testContext, ADMIN_USER, ABSTRACT_STIX_REF_RELATIONSHIP, { fromId: id, baseData: true }) as { entity_type: string; toId: string }[];
    return relations.map((relation) => `${relation.entity_type}:${relation.toId}`).sort();
  };

  it('should write each meta relation once when a twin and a richer twin follow the creation in the batch', async () => {
    const author = await direct({ name: 'CREATION_CHAIN_AUTHOR' }, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    const label = await direct({ value: 'creation-chain-label' }, ENTITY_TYPE_LABEL);
    const other = await direct({ value: 'creation-chain-other' }, ENTITY_TYPE_LABEL);
    const reference = await direct({ source_name: 'creation-chain', url: 'https://creation-chain.test/ref' }, ENTITY_TYPE_EXTERNAL_REFERENCE);
    const input = {
      name: 'CREATION_CHAIN_MALWARE',
      createdBy: author.internal_id,
      objectMarking: [MARKING_TLP_GREEN],
      objectLabel: [label.internal_id],
      externalReferences: [reference.internal_id],
    };
    const [creation, twin, richer] = await chainOnCreation([input, input, { ...input, objectLabel: [label.internal_id, other.internal_id] }]);
    expect([twin.internal_id, richer.internal_id]).toEqual([creation.internal_id, creation.internal_id]);
    const refs = await refsOf(creation.internal_id);
    expect(refs, 'no meta relation written twice').toEqual(R.uniq(refs));
    expect(refs.filter((ref) => ref.startsWith('object-label:'))).toEqual([`object-label:${label.internal_id}`, `object-label:${other.internal_id}`].sort());
    expect(refs.filter((ref) => ref.startsWith('created-by:'))).toEqual([`created-by:${author.internal_id}`]);
    expect(refs.filter((ref) => ref.startsWith('external-reference:'))).toEqual([`external-reference:${reference.internal_id}`]);
    expect(refs.filter((ref) => ref.startsWith('object-marking:'))).toHaveLength(1);
  });
});
