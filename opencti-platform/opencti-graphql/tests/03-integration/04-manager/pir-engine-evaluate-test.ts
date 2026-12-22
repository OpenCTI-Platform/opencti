import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { v4 as uuidv4 } from 'uuid';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { internalLoadById } from '../../../src/database/middleware-loader';
import { createEntity, createRelation, deleteElementById, storeLoadByIdWithRefs } from '../../../src/database/middleware';
import { convertStoreToStix_2_1 } from '../../../src/database/stix-2-1-converter';
import { resetCacheForEntity } from '../../../src/database/cache';
import { addLabel } from '../../../src/domain/label';
import { addKillChainPhase } from '../../../src/domain/killChainPhase';
import { stixDomainObjectDeleteRelation } from '../../../src/domain/stixDomainObject';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { getFullFilterKeyTestersMap } from '../../../src/utils/filtering/filtering-stix/stix-testers';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { type FilterGroup, FilterMode, FilterOperator, PirRuleKind, PirRelationshipSide, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_ATTACK_PATTERN, ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_KILL_CHAIN_PHASE, ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { RELATION_OBJECT_LABEL } from '../../../src/schema/stixRefRelationship';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';
import { ENTITY_TYPE_PIR, type BasicStoreEntityPir, type ParsedPir, type ParsedPirCriterion, type ParsedPirRule } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation, StoreObject } from '../../../src/types/store';
import type { DataEvent, SseEvent } from '../../../src/types/event';
import type { StixObject } from '../../../src/types/stix-2-1-common';
import { prepareBatch } from '../../../src/modules/pir/engine/pir-engine-batch';
import { buildPirRuleProfiles, buildRuleProfile } from '../../../src/modules/pir/engine/pir-engine-rules';
import type { BatchElement, Candidate } from '../../../src/modules/pir/engine/pir-engine-types';
import { newPirEngineMetrics, type PirEngineMetrics } from '../../../src/modules/pir/engine/pir-engine-metrics';
import { evaluatePirEntitiesToFlag } from '../../../src/modules/pir/engine/pir-engine';
import { evaluateRule, type EvaluateRuleOptions, PIR_ENGINE_IDS_CHUNK, type RuleResult } from '../../../src/modules/pir/engine/pir-engine-evaluate';
import * as evaluateModule from '../../../src/modules/pir/engine/pir-engine-evaluate';
import { logApp } from '../../../src/config/conf';
import { FunctionalError } from '../../../src/config/errors';

const PREFIX = 'pir-engine-evaluate';

/**
 * Build a filter group whose filters are AND-ed, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @param mode How the filters combine.
 * @returns A filter group.
 */
const buildFilters = (filters: [string, unknown[], FilterOperator?][], mode = FilterMode.And): FilterGroup => ({
  mode,
  filterGroups: [],
  filters: filters.map(([key, values, operator]) => ({
    key: [key],
    values: values as string[],
    operator: operator ?? FilterOperator.Eq,
    mode: FilterMode.Or,
  })),
});

/**
 * Build a parsed rule.
 *
 * @param kind The kind of the rule.
 * @param filters The filters of the rule.
 * @param relationshipSide The relationship side, for a relationship rule.
 * @returns A parsed rule.
 */
const buildRule = (kind: ParsedPirRule['kind'], filters: FilterGroup, relationshipSide?: ParsedPirRule['relationship_side']): ParsedPirRule => ({
  kind,
  filters,
  ...(relationshipSide ? { relationship_side: relationshipSide } : {}),
});

/**
 * Build a parsed PIR holding a single criterion with a single rule.
 *
 * @param entityTypesToFlag The entity types to flag of the criterion.
 * @param rule The rule.
 * @param pirFilters The global filters of the PIR.
 * @returns The PIR and its criterion.
 */
const buildPir = (entityTypesToFlag: string[], rule: ParsedPirRule, pirFilters?: FilterGroup) => {
  const criterion: ParsedPirCriterion = {
    id: uuidv4(),
    name: `${PREFIX} criterion`,
    weight: 1,
    entity_types_to_flag: entityTypesToFlag,
    mode: 'and',
    rules: [rule],
  };
  const pir = {
    id: uuidv4(),
    name: `${PREFIX} pir`,
    description: '',
    pir_rescan_days: 0,
    pir_criteria: [criterion],
    pir_filters: pirFilters ?? buildFilters([]),
  } as unknown as ParsedPir;

  return {
    pir,
    criterion,
  };
};

/**
 * Turn STIX payloads into batch elements, as created by stream events.
 *
 * @param payloads The STIX payloads.
 * @returns The batch elements.
 */
const toElements = (payloads: StixObject[]): BatchElement[] => {
  const events = payloads.map((stix) => ({
    id: `${Date.now()}-0`,
    event: 'create',
    data: {
      version: '4',
      scope: 'external',
      type: 'create',
      origin: {},
      message: 'test',
      data: stix,
    },
  } as unknown as SseEvent<DataEvent>));

  return prepareBatch(events);
};

/**
 * Load an element and build its STIX payload with the platform converter.
 *
 * @param id The internal id of the element.
 * @returns The STIX payload of the element.
 */
const loadStix = async (id: string): Promise<StixObject> => {
  const instance = await storeLoadByIdWithRefs<StoreObject>(testContext, ADMIN_USER, id);

  return convertStoreToStix_2_1(instance as StoreObject);
};

let testerKeys: Set<string>;

/**
 * The ISO date of the updated_at of an element, as stored in Elasticsearch (the object returned by a creation can
 * hold a slightly different date).
 *
 * @param element The element.
 * @returns The ISO date.
 */
const storedUpdatedAt = async (element: { internal_id: string }): Promise<string> => {
  const stored = await internalLoadById<BasicStoreRelation>(testContext, ADMIN_USER, element.internal_id);

  return new Date(stored.updated_at).toISOString();
};

/**
 * Evaluate the only rule of the only criterion of a PIR.
 *
 * @param pir The PIR.
 * @param candidates The candidates.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @param options The options of evaluateRule.
 * @returns The result of the rule.
 */
const evaluate = (
  pir: ParsedPir,
  candidates: Candidate[],
  elements: BatchElement[],
  metrics: PirEngineMetrics,
  options?: EvaluateRuleOptions,
): Promise<RuleResult> => {
  const [criterion] = pir.pir_criteria;

  return evaluateRule(
    testContext,
    pir,
    criterion,
    0,
    buildRuleProfile(criterion.rules[0], testerKeys),
    candidates,
    elements,
    metrics,
    options,
  );
};

/**
 * Build the candidate of an entity.
 *
 * @param entity The entity.
 * @returns The candidate.
 */
const candidateOf = (entity: BasicStoreEntity): Candidate => ({
  id: entity.internal_id,
  entityType: entity.entity_type,
});

/**
 * Build the dynamic rule "exploits ∧ dynamicTo{label}", entity to flag on side from.
 *
 * @param labelId The internal id of the label.
 * @returns The rule.
 */
const buildExploitsLabelledRule = (labelId: string) => buildRule('relationship', buildFilters([
  ['entity_type', ['exploits']],
  ['dynamicTo', [buildFilters([['objectLabel', [labelId]]])]],
]), 'from');

/**
 * Build the dynamic rule "exploits ∧ (dynamicTo{label} ∨ confidence ≥ 90)", entity to flag on side from.
 *
 * @param labelId The internal id of the label.
 * @returns The rule.
 */
const buildExploitsLabelledOrConfidentRule = (labelId: string) => buildRule('relationship', {
  mode: FilterMode.And,
  filters: buildFilters([['entity_type', ['exploits']]]).filters,
  filterGroups: [buildFilters([
    ['dynamicTo', [buildFilters([['objectLabel', [labelId]]])]],
    ['confidence', ['90'], FilterOperator.Gte],
  ], FilterMode.Or)],
}, 'from');

describe('Pir engine: evaluateRule()', () => {
  let label: BasicStoreEntity;
  let killChainPhase: BasicStoreEntity;
  let m1: BasicStoreEntity;
  let m2: BasicStoreEntity;
  let a1: BasicStoreEntity;
  let p1: BasicStoreEntity;
  let p2: BasicStoreEntity;
  let v1: BasicStoreEntity;
  let o1: BasicStoreEntity;
  let r1: BasicStoreEntity;
  let a1UsesM1: BasicStoreRelation;
  let m1UsesP1: BasicStoreRelation;
  let m1UsesP2: BasicStoreRelation;
  let m2ExploitsV1: BasicStoreRelation;
  let m1NegativeSighting: BasicStoreRelation;
  let storedPir: BasicStoreEntityPir;

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
    testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(testContext, PIR_MANAGER_USER)));

    label = await addLabel(testContext, ADMIN_USER, { value: `${PREFIX}-x` });
    killChainPhase = await addKillChainPhase(testContext, ADMIN_USER, {
      kill_chain_name: `${PREFIX}-kill-chain`,
      phase_name: 'collection',
      x_opencti_order: 0,
    });
    m1 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M1`,
      malware_types: ['spyware'],
      confidence: 10,
    }, ENTITY_TYPE_MALWARE);
    m2 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} M2`,
      confidence: 100,
    }, ENTITY_TYPE_MALWARE);
    a1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A1` }, ENTITY_TYPE_INTRUSION_SET);
    p1 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} P1`,
      killChainPhases: [killChainPhase.id],
    }, ENTITY_TYPE_ATTACK_PATTERN);
    p2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} P2` }, ENTITY_TYPE_ATTACK_PATTERN);
    v1 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} V1`,
      objectLabel: [label.id],
    }, ENTITY_TYPE_VULNERABILITY);
    o1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} O1` }, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    a1UsesM1 = await createRelation(testContext, ADMIN_USER, {
      fromId: a1.id,
      toId: m1.id,
      relationship_type: 'uses',
      confidence: 90,
    });
    m1UsesP1 = await createRelation(testContext, ADMIN_USER, {
      fromId: m1.id,
      toId: p1.id,
      relationship_type: 'uses',
      confidence: 90,
    });
    m1UsesP2 = await createRelation(testContext, ADMIN_USER, {
      fromId: m1.id,
      toId: p2.id,
      relationship_type: 'uses',
    });
    m2ExploitsV1 = await createRelation(testContext, ADMIN_USER, {
      fromId: m2.id,
      toId: v1.id,
      relationship_type: 'exploits',
      confidence: 20,
      createdBy: o1.id,
    });
    m1NegativeSighting = await createRelation(testContext, ADMIN_USER, {
      fromId: m1.id,
      toId: o1.id,
      relationship_type: STIX_SIGHTING_RELATIONSHIP,
      x_opencti_negative: true,
      attribute_count: 1,
    });
    r1 = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} R1`,
      published: '2026-11-25T00:00:00.000Z',
      report_types: ['threat-report'],
      objects: [m1.id, a1.id],
      createdBy: o1.id,
    }, ENTITY_TYPE_CONTAINER_REPORT);

    // A stored PIR referencing A1 in a fromId rule puts A1 in the resolved filters cache, as in production.
    storedPir = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} stored pir`,
      pir_type: PirType.ThreatLandscape,
      pir_rescan_days: 0,
      pir_filters: buildFilters([]),
      pir_criteria: [{
        name: `${PREFIX} stored criterion`,
        weight: 1,
        entity_types_to_flag: [ENTITY_TYPE_MALWARE],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Relationship,
          relationship_side: PirRelationshipSide.To,
          filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
        }],
      }],
    }) as BasicStoreEntityPir;
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  afterAll(async () => {
    if (storedPir) {
      await deletePir(testContext, ADMIN_USER, storedPir.id);
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    // Deleting the entities deletes their relationships. Skipped when beforeAll failed before creating them.
    const created: [BasicStoreEntity | undefined, string][] = [
      [r1, ENTITY_TYPE_CONTAINER_REPORT],
      [m1, ENTITY_TYPE_MALWARE],
      [m2, ENTITY_TYPE_MALWARE],
      [a1, ENTITY_TYPE_INTRUSION_SET],
      [p1, ENTITY_TYPE_ATTACK_PATTERN],
      [p2, ENTITY_TYPE_ATTACK_PATTERN],
      [v1, ENTITY_TYPE_VULNERABILITY],
      [o1, ENTITY_TYPE_IDENTITY_ORGANIZATION],
      [killChainPhase, ENTITY_TYPE_KILL_CHAIN_PHASE],
      [label, ENTITY_TYPE_LABEL],
    ];
    for (const [entity, type] of created) {
      if (entity) {
        await deleteElementById(testContext, ADMIN_USER, entity.id, type);
      }
    }
    vi.restoreAllMocks();
  });

  it('entity rule from Elasticsearch: malware_types spyware matches M1 only', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));
    const metrics = newPirEngineMetrics(pir.id);

    const result = await evaluate(pir, [candidateOf(m1), candidateOf(m2), candidateOf(a1)], [], metrics);

    expect([...result.keys()]).toEqual([m1.id]);
    expect(result.get(m1.id)).toEqual([{ elementId: m1.id }]);
    expect(metrics.elasticQueries).toBe(1);
  });

  it('entity rule from payload: confidence answers M1 from its payload and M2 from Elasticsearch', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['confidence', ['50'], FilterOperator.Lte]])));
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(m1.id)]);

    const result = await evaluate(pir, [candidateOf(m1), candidateOf(m2)], elements, metrics);

    expect([...result.keys()]).toEqual([m1.id]);
    expect(metrics.elasticQueries).toBe(1);
    // M1 alone is answered from its payload, without any query.
    const m1Metrics = newPirEngineMetrics(pir.id);
    const m1Result = await evaluate(pir, [candidateOf(m1)], elements, m1Metrics);
    expect([...m1Result.keys()]).toEqual([m1.id]);
    expect(m1Metrics.elasticQueries).toBe(0);
  });

  it('ids-only rule answers from the candidate without querying', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('entity', buildFilters([['ids', [m1.id]], ['entity_type', [ENTITY_TYPE_MALWARE]]])),
    );
    const metrics = newPirEngineMetrics(pir.id);

    const result = await evaluate(pir, [candidateOf(m1), candidateOf(m2)], [], metrics);

    expect([...result.keys()]).toEqual([m1.id]);
    expect(result.get(m1.id)).toEqual([{ elementId: m1.id }]);
    expect(metrics.elasticQueries).toBe(0);
  });

  it('relationship rule from payload: uses ∧ fromId=A1, side to, matches M1 with evidence A1-uses-M1', async () => {
    const pir = parsePir(storedPir);
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(a1UsesM1.id)]);

    const result = await evaluateRule(
      testContext,
      pir,
      pir.pir_criteria[0],
      0,
      buildRuleProfile(pir.pir_criteria[0].rules[0], testerKeys),
      [candidateOf(m1)],
      elements,
      metrics,
    );

    expect([...result.keys()]).toEqual([m1.id]);
    expect(result.get(m1.id)).toEqual([{ elementId: a1UsesM1.id, authorId: null, updatedAt: await storedUpdatedAt(a1UsesM1) }]);
    // The payload is the gate, Elasticsearch collects the complete evidence.
    expect(metrics.elasticQueries).toBe(1);
  });

  it('relationship rule from payload: the evidence holds the older matching relationship too', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['uses']], ['toTypes', [ENTITY_TYPE_ATTACK_PATTERN]]]), 'from'),
    );
    const metrics = newPirEngineMetrics(pir.id);
    // M1 uses P1 is older, M1 uses P2 is the only relationship of the batch.
    const elements = toElements([await loadStix(m1UsesP2.id)]);

    const result = await evaluate(pir, [candidateOf(m1)], elements, metrics);

    expect([...result.keys()]).toEqual([m1.id]);
    expect(new Set(result.get(m1.id)?.map(({ elementId }) => elementId))).toEqual(new Set([m1UsesP1.id, m1UsesP2.id]));
  });

  it('payloadDecidesNo skips Elasticsearch when the payload fails', async () => {
    // A1 uses M1 has confidence 90, R1 does not hold M2.
    const usesPir = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['uses']], ['confidence', ['95'], FilterOperator.Gte]]), 'to'),
    ).pir;
    const reportPir = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('container', buildFilters([['entity_type', [ENTITY_TYPE_CONTAINER_REPORT]]])),
    ).pir;
    const usesElements = toElements([await loadStix(a1UsesM1.id)]);
    const reportElements = toElements([await loadStix(r1.id), await loadStix(m2.id)]);
    const decidedMetrics = newPirEngineMetrics(usesPir.id);
    const fallbackMetrics = newPirEngineMetrics(usesPir.id);

    const usesDecided = await evaluate(usesPir, [candidateOf(m1)], usesElements, decidedMetrics, { payloadDecidesNo: new Set([m1.id]) });
    const reportDecided = await evaluate(reportPir, [candidateOf(m2)], reportElements, decidedMetrics, { payloadDecidesNo: new Set([m2.id]) });
    const usesFallback = await evaluate(usesPir, [candidateOf(m1)], usesElements, fallbackMetrics);

    // Both candidates are decided "not satisfied" by the payload gate, without any query.
    expect(usesDecided.size).toBe(0);
    expect(reportDecided.size).toBe(0);
    expect(decidedMetrics.elasticQueries).toBe(0);
    // Without the option, the failed payload check falls back to Elasticsearch.
    expect(usesFallback.size).toBe(0);
    expect(fallbackMetrics.elasticQueries).toBe(1);
  });

  it('payloadDecidesNo still queries Elasticsearch for complete evidence when the payload passes', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['uses']], ['toTypes', [ENTITY_TYPE_ATTACK_PATTERN]]]), 'from'),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(m1UsesP2.id)]);

    const result = await evaluate(pir, [candidateOf(m1)], elements, metrics, { payloadDecidesNo: new Set([m1.id]) });

    expect(new Set(result.get(m1.id)?.map(({ elementId }) => elementId))).toEqual(new Set([m1UsesP1.id, m1UsesP2.id]));
    expect(metrics.elasticQueries).toBe(1);
  });

  it('relationship rule from Elasticsearch when the event is about the entity to flag', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['uses']]]), 'to'),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(m1.id)]);

    const result = await evaluate(pir, [candidateOf(m1)], elements, metrics);

    expect([...result.keys()]).toEqual([m1.id]);
    expect(result.get(m1.id)).toEqual([{ elementId: a1UsesM1.id, authorId: null, updatedAt: await storedUpdatedAt(a1UsesM1) }]);
    expect(metrics.elasticQueries).toBe(1);
  });

  it('only the relationship_side end gets evidence', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET],
      buildRule('relationship', buildFilters([['entity_type', ['uses']]]), 'to'),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(a1UsesM1.id)]);

    const result = await evaluate(pir, [candidateOf(a1), candidateOf(m1)], elements, metrics);

    expect([...result.keys()]).toEqual([m1.id]);
    expect(result.get(m1.id)).toEqual([{ elementId: a1UsesM1.id, authorId: null, updatedAt: await storedUpdatedAt(a1UsesM1) }]);
  });

  it('negative sightings are ignored', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', [STIX_SIGHTING_RELATIONSHIP]]]), 'from'),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(m1NegativeSighting.id)]);

    const result = await evaluate(pir, [candidateOf(m1)], elements, metrics);

    expect(result.size).toBe(0);
    expect(metrics.elasticQueries).toBe(1);
  });

  it('container rule: Report matches M1 and A1 with evidence R1', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET],
      buildRule('container', buildFilters([['report_types', ['threat-report']]])),
    );
    const metrics = newPirEngineMetrics(pir.id);

    const result = await evaluate(pir, [candidateOf(m1), candidateOf(a1), candidateOf(m2)], [], metrics);

    expect(new Set(result.keys())).toEqual(new Set([m1.id, a1.id]));
    expect(result.get(m1.id)).toEqual([{ elementId: r1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(r1) }]);
    expect(result.get(a1.id)).toEqual([{ elementId: r1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(r1) }]);

    // The other objects of R1 are not candidates: they get nothing.
    const withoutA1 = await evaluate(pir, [candidateOf(m1), candidateOf(m2)], [], metrics);

    expect([...withoutA1.keys()]).toEqual([m1.id]);
  });

  it('container rule from payload: the Report payload answers its objects', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE, ENTITY_TYPE_INTRUSION_SET],
      buildRule('container', buildFilters([['entity_type', [ENTITY_TYPE_CONTAINER_REPORT]]])),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(r1.id), await loadStix(m1.id)]);

    const result = await evaluate(pir, [candidateOf(m1), candidateOf(a1), candidateOf(m2)], elements, metrics);

    expect(new Set(result.keys())).toEqual(new Set([m1.id, a1.id]));
    expect(result.get(a1.id)).toEqual([{ elementId: r1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(r1) }]);
    // A1's standard id is not in the batch (one query), then one query collects the complete evidence.
    expect(metrics.elasticQueries).toBe(2);
  });

  it('dynamicTo: exploits ∧ dynamicTo{label x} matches M2 with one lookup', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildExploitsLabelledRule(label.id),
    );
    const metrics = newPirEngineMetrics(pir.id);

    const result = await evaluate(pir, [candidateOf(m2), candidateOf(m1)], [], metrics);

    expect([...result.keys()]).toEqual([m2.id]);
    // The author is read from the relationship stored in Elasticsearch.
    expect(result.get(m2.id)).toEqual([{ elementId: m2ExploitsV1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(m2ExploitsV1) }]);
    // One query for the relationships, one lookup of their ends.
    expect(metrics.elasticQueries).toBe(2);
  });

  it('dynamicTo from payload: the payload check and the evidence query share one lookup', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildExploitsLabelledRule(label.id),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(m2ExploitsV1.id)]);

    const result = await evaluate(pir, [candidateOf(m2)], elements, metrics);

    expect([...result.keys()]).toEqual([m2.id]);
    // Payload check: one lookup. Evidence: the relationships, whose end was already looked up.
    expect(metrics.elasticQueries).toBe(2);
  });

  it('dynamicTo inside an or group: exploits ∧ (dynamicTo{label x} ∨ confidence ≥ 90)', async () => {
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildExploitsLabelledOrConfidentRule(label.id),
    );
    const elasticMetrics = newPirEngineMetrics(pir.id);
    const payloadMetrics = newPirEngineMetrics(pir.id);

    const fromElastic = await evaluate(pir, [candidateOf(m2)], [], elasticMetrics);
    // With payloadDecidesNo, a payload gate that failed would leave M2 unsatisfied.
    const fromPayload = await evaluate(
      pir,
      [candidateOf(m2)],
      toElements([await loadStix(m2ExploitsV1.id)]),
      payloadMetrics,
      { payloadDecidesNo: new Set([m2.id]) },
    );

    expect(fromElastic.get(m2.id)).toEqual([{ elementId: m2ExploitsV1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(m2ExploitsV1) }]);
    expect(fromPayload.get(m2.id)).toEqual([{ elementId: m2ExploitsV1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(m2ExploitsV1) }]);
  });

  it('dynamicTo alone in a nested and group: exploits ∧ (dynamicTo{label x}) matches M2', async () => {
    const rule = buildRule('relationship', {
      mode: FilterMode.And,
      filters: buildFilters([['entity_type', ['exploits']]]).filters,
      filterGroups: [buildFilters([['dynamicTo', [buildFilters([['objectLabel', [label.id]]])]]])],
    }, 'from');
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], rule);
    const elasticMetrics = newPirEngineMetrics(pir.id);
    const payloadMetrics = newPirEngineMetrics(pir.id);

    const fromElastic = await evaluate(pir, [candidateOf(m2)], [], elasticMetrics);
    const fromPayload = await evaluate(pir, [candidateOf(m2)], toElements([await loadStix(m2ExploitsV1.id)]), payloadMetrics);

    expect(fromElastic.get(m2.id)).toEqual([{ elementId: m2ExploitsV1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(m2ExploitsV1) }]);
    expect(fromPayload.get(m2.id)).toEqual([{ elementId: m2ExploitsV1.id, authorId: o1.id, updatedAt: await storedUpdatedAt(m2ExploitsV1) }]);
  });

  it('dynamicTo negated: exploits ∧ dynamicTo not {label x} does not match M2', async () => {
    const rule = buildRule('relationship', buildFilters([
      ['entity_type', ['exploits']],
      ['dynamicTo', [buildFilters([['objectLabel', [label.id]]])], FilterOperator.NotEq],
    ]), 'from');
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], rule);
    const metrics = newPirEngineMetrics(pir.id);

    const fromElastic = await evaluate(pir, [candidateOf(m2)], [], metrics);
    const fromPayload = await evaluate(pir, [candidateOf(m2)], toElements([await loadStix(m2ExploitsV1.id)]), metrics);

    // V1, the target of M2 exploits V1, is labelled x.
    expect(fromElastic.size).toBe(0);
    expect(fromPayload.size).toBe(0);
  });

  it('dynamicTo after unlabel: V1 loses x then M2 no longer matches', async () => {
    await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, v1.id, label.id, RELATION_OBJECT_LABEL);
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildExploitsLabelledRule(label.id));
    const orPir = buildPir([ENTITY_TYPE_MALWARE], buildExploitsLabelledOrConfidentRule(label.id)).pir;
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(m2ExploitsV1.id)]);

    const fromElastic = await evaluate(pir, [candidateOf(m2)], [], metrics);
    const fromPayload = await evaluate(pir, [candidateOf(m2)], elements, metrics);
    // M2 exploits V1 has confidence 20: the other branch of the or group does not hold either.
    const orFromElastic = await evaluate(orPir, [candidateOf(m2)], [], metrics);
    const orFromPayload = await evaluate(orPir, [candidateOf(m2)], elements, metrics);

    expect(fromElastic.size).toBe(0);
    expect(fromPayload.size).toBe(0);
    expect(orFromElastic.size).toBe(0);
    expect(orFromPayload.size).toBe(0);
  });

  it('pir_filters confidence applies to relationships, not to the entity to flag', async () => {
    const confidenceFilters = buildFilters([['confidence', ['50'], FilterOperator.Gte]]);
    const entityPir = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])), confidenceFilters);
    const exploitsPir = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['exploits']]]), 'from'),
      confidenceFilters,
    );
    const usesPir = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['uses']]]), 'to'),
      confidenceFilters,
    );
    const metrics = newPirEngineMetrics(entityPir.pir.id);

    // M1 has confidence 10, M2 exploits V1 has confidence 20, A1 uses M1 has confidence 90.
    const entityResult = await evaluate(entityPir.pir, [candidateOf(m1)], [], metrics);
    const exploitsFromElastic = await evaluate(exploitsPir.pir, [candidateOf(m2)], [], metrics);
    const exploitsFromPayload = await evaluate(exploitsPir.pir, [candidateOf(m2)], toElements([await loadStix(m2ExploitsV1.id)]), metrics);
    const usesResult = await evaluate(usesPir.pir, [candidateOf(m1)], [], metrics);

    expect([...entityResult.keys()]).toEqual([m1.id]);
    expect(exploitsFromElastic.size).toBe(0);
    expect(exploitsFromPayload.size).toBe(0);
    expect([...usesResult.keys()]).toEqual([m1.id]);
  });

  it('absence: regardingOf not_eq uses P1 matches M2, not M1', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([[
      'regardingOf',
      [{ key: 'id', values: [p1.id] }, { key: 'relationship_type', values: ['uses'] }],
      FilterOperator.NotEq,
    ]])));
    const metrics = newPirEngineMetrics(pir.id);

    const result = await evaluate(pir, [candidateOf(m1), candidateOf(m2)], [], metrics);

    expect([...result.keys()]).toEqual([m2.id]);
    expect(m1UsesP1.toId).toBe(p1.id);
  });

  it('a candidate outside the entity types to flag gives nothing, without querying', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));
    const metrics = newPirEngineMetrics(pir.id);

    const result = await evaluate(pir, [candidateOf(a1)], [], metrics);

    expect(result.size).toBe(0);
    expect(metrics.elasticQueries).toBe(0);
  });

  it('a rule missing from its criterion throws', async () => {
    const {
      pir,
      criterion,
    } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));
    const metrics = newPirEngineMetrics(pir.id);

    await expect(evaluateRule(
      testContext,
      pir,
      criterion,
      1,
      buildRuleProfile(criterion.rules[0], testerKeys),
      [candidateOf(m1)],
      [],
      metrics,
    )).rejects.toThrow('Missing PIR rule');
  });

  it('a relationship rule without relationship_side throws', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('relationship', buildFilters([['entity_type', ['uses']]])));
    const metrics = newPirEngineMetrics(pir.id);

    await expect(evaluate(pir, [candidateOf(m1)], [], metrics)).rejects.toThrow('PIR relationship rule without relationship_side');
  });

  it('evidence read from Elasticsearch carries the updated_at of its element', async () => {
    const { pir: relationshipPir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]), 'to'),
    );
    const { pir: entityPir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));

    const relationshipResult = await evaluate(relationshipPir, [candidateOf(m1)], [], newPirEngineMetrics(relationshipPir.id));
    const entityResult = await evaluate(entityPir, [candidateOf(m1)], [], newPirEngineMetrics(entityPir.id));

    expect(relationshipResult.get(m1.id)?.[0].updatedAt).toBe(await storedUpdatedAt(a1UsesM1));
    expect(entityResult.get(m1.id)).toEqual([{ elementId: m1.id }]);
    expect(entityResult.get(m1.id)?.[0]).not.toHaveProperty('updatedAt');
  });

  it('evaluatePirEntitiesToFlag evaluates the given entities to flag for every matching criterion', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));
    const [criterionA] = pir.pir_criteria;
    const criterionB: ParsedPirCriterion = {
      ...criterionA,
      id: uuidv4(),
      entity_types_to_flag: [ENTITY_TYPE_INTRUSION_SET],
      rules: [buildRule('entity', buildFilters([['name', [`${PREFIX} no such name`]]]))],
    };
    pir.pir_criteria = [criterionA, criterionB];
    const metrics = newPirEngineMetrics(pir.id);

    const { results, failed } = await evaluatePirEntitiesToFlag(
      testContext,
      pir,
      buildPirRuleProfiles(pir, testerKeys),
      [candidateOf(m1), candidateOf(m2), candidateOf(a1)],
      metrics,
    );

    expect([...results.keys()]).toEqual([criterionA.id, criterionB.id]);
    expect([...(results.get(criterionA.id)?.keys() ?? [])]).toEqual([m1.id]);
    expect(results.get(criterionA.id)?.get(m1.id)).toEqual([{ elementId: m1.id }]);
    expect(results.get(criterionB.id)?.size).toBe(0);
    expect(failed.size).toBe(0);
  });

  it('evaluatePirEntitiesToFlag reports the pairs whose evaluation failed', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));
    const [criterion] = pir.pir_criteria;
    const metrics = newPirEngineMetrics(pir.id);
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , , , , candidates] = args;
      if (candidates.some((candidate) => candidate.id === m1.id)) {
        throw FunctionalError('Evaluation failure for the test');
      }

      return originalEvaluateRule(...args);
    });
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    try {
      const { results, failed } = await evaluatePirEntitiesToFlag(
        testContext,
        pir,
        buildPirRuleProfiles(pir, testerKeys),
        [candidateOf(m1), candidateOf(m2)],
        metrics,
      );

      expect(results.get(criterion.id)?.has(m1.id)).toBe(false);
      expect([...failed]).toEqual([`${criterion.id}:${m1.id}`]);
      expect(metrics.candidateErrors).toBe(1);
    } finally {
      evaluateSpy.mockRestore();
      errorSpy.mockRestore();
    }
  });

  it('chunks candidate ids above PIR_ENGINE_IDS_CHUNK', async () => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', buildFilters([['malware_types', ['spyware']]])));
    const metrics = newPirEngineMetrics(pir.id);
    const fakeCandidates: Candidate[] = Array.from({ length: 2500 }, () => ({
      id: uuidv4(),
      entityType: ENTITY_TYPE_MALWARE,
    }));

    const result = await evaluate(pir, [...fakeCandidates, candidateOf(m1)], [], metrics);

    expect(Math.ceil(2501 / PIR_ENGINE_IDS_CHUNK)).toBe(3);
    expect(metrics.elasticQueries).toBe(3);
    expect([...result.keys()]).toEqual([m1.id]);
  });
});

describe('Pir engine: evaluateRule() text conditions', () => {
  const created: BasicStoreEntity[] = [];

  /**
   * Create a malware, removed after the tests.
   *
   * @param name The name of the malware.
   * @param description The description of the malware.
   * @returns The malware.
   */
  const createMalware = async (name: string, description?: string): Promise<BasicStoreEntity> => {
    const malware = await createEntity(testContext, ADMIN_USER, {
      name,
      description,
    }, ENTITY_TYPE_MALWARE) as BasicStoreEntity;
    created.push(malware);

    return malware;
  };

  /**
   * Evaluate an entity rule on a set of malwares twice: with candidates coming from stream payloads, then from ids
   * only. Both go through the platform's list query: a text operator is never answered from a payload.
   *
   * @param filters The filters of the rule.
   * @param malwares The malwares to evaluate.
   * @returns The ids satisfying the rule from payloads and from ids only.
   */
  const evaluateBothWays = async (filters: FilterGroup, malwares: BasicStoreEntity[]) => {
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], buildRule('entity', filters));
    const payloadMetrics = newPirEngineMetrics(pir.id);
    const idsMetrics = newPirEngineMetrics(pir.id);
    const elements = toElements(await Promise.all(malwares.map((malware) => loadStix(malware.id))));
    const candidates = malwares.map((malware) => ({
      id: malware.internal_id,
      entityType: malware.entity_type,
    }));
    const [criterion] = pir.pir_criteria;
    const profile = buildRuleProfile(criterion.rules[0], testerKeys);

    const fromPayloads = await evaluateRule(testContext, pir, criterion, 0, profile, candidates, elements, payloadMetrics);
    const fromIds = await evaluateRule(testContext, pir, criterion, 0, profile, candidates, [], idsMetrics);

    // A text operator is never answered from a payload: Elasticsearch is queried with every payload in the batch.
    expect(payloadMetrics.elasticQueries).toBeGreaterThan(0);

    return {
      fromPayloads: new Set(fromPayloads.keys()),
      fromIds: new Set(fromIds.keys()),
    };
  };

  beforeAll(async () => {
    testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(testContext, PIR_MANAGER_USER)));
  });

  afterAll(async () => {
    for (const entity of created) {
      await deleteElementById(testContext, ADMIN_USER, entity.id, entity.entity_type);
    }
  });

  it('search on a quoted phrase matches the phrase, not its words apart', async () => {
    const match = await createMalware(`${PREFIX} phrase match`, 'advances in quantum computing');
    const other = await createMalware(`${PREFIX} phrase other`, 'quantum of computing');

    const {
      fromPayloads,
      fromIds,
    } = await evaluateBothWays(
      buildFilters([['description', ['"quantum computing"'], FilterOperator.Search]]),
      [match, other],
    );

    expect(fromPayloads).toEqual(new Set([match.id]));
    expect(fromIds).toEqual(fromPayloads);
  });

  it('starts_with matches the beginning of the name only', async () => {
    const match = await createMalware(`LockBit-${uuidv4()}`);
    const other = await createMalware(`BlackLock-${uuidv4()}`);

    const {
      fromPayloads,
      fromIds,
    } = await evaluateBothWays(
      buildFilters([['name', ['Lock'], FilterOperator.StartsWith]]),
      [match, other],
    );

    expect(fromPayloads).toEqual(new Set([match.id]));
    expect(fromIds).toEqual(fromPayloads);
  });

  it('search with several words matches a text holding any of them', async () => {
    const match = await createMalware(`${PREFIX} words match`, 'a campaign of extortion');
    const other = await createMalware(`${PREFIX} words other`, 'a quiet campaign');

    const {
      fromPayloads,
      fromIds,
    } = await evaluateBothWays(
      buildFilters([['description', ['ransomware extortion'], FilterOperator.Search]]),
      [match, other],
    );

    expect(fromPayloads).toEqual(new Set([match.id]));
    expect(fromIds).toEqual(fromPayloads);
  });

  it('search on a short word matches the word, not a text containing its letters', async () => {
    const match = await createMalware(`${PREFIX} short match`, 'new AI models');
    const other = await createMalware(`${PREFIX} short other`, 'send an email');

    const {
      fromPayloads,
      fromIds,
    } = await evaluateBothWays(
      buildFilters([['description', ['AI'], FilterOperator.Search]]),
      [match, other],
    );

    expect(fromPayloads).toEqual(new Set([match.id]));
    expect(fromIds).toEqual(fromPayloads);
  });

  it('search on the name gives the same set whatever the case of the search', async () => {
    const match = await createMalware(`${PREFIX} case AI toolkit`);
    const other = await createMalware(`${PREFIX} case other`);

    const lower = await evaluateBothWays(buildFilters([['name', ['ai'], FilterOperator.Search]]), [match, other]);
    const upper = await evaluateBothWays(buildFilters([['name', ['AI'], FilterOperator.Search]]), [match, other]);

    expect(lower.fromPayloads).toEqual(upper.fromPayloads);
    expect(lower.fromIds).toEqual(lower.fromPayloads);
    expect(upper.fromIds).toEqual(upper.fromPayloads);
    expect(upper.fromPayloads).toEqual(new Set([match.id]));
  });

  it('a relationship rule with a text operator and a dynamic filter never decides from a payload', async () => {
    const source = await createMalware(`${PREFIX} relationship source`);
    const target = await createMalware(`${PREFIX} relationship target`, 'text condition target');
    const relation = await createRelation(testContext, ADMIN_USER, {
      fromId: source.id,
      toId: target.id,
      relationship_type: 'variant-of',
      description: 'quantum computing link',
    }) as BasicStoreRelation;
    const rule = buildRule('relationship', buildFilters([
      ['entity_type', ['variant-of']],
      ['description', ['quantum'], FilterOperator.Search],
      ['dynamicTo', [buildFilters([['description', ['target'], FilterOperator.Search]])]],
    ]), 'from');
    const { pir } = buildPir([ENTITY_TYPE_MALWARE], rule);
    const metrics = newPirEngineMetrics(pir.id);
    const [criterion] = pir.pir_criteria;
    const elements = toElements([await loadStix(relation.id)]);

    const result = await evaluateRule(
      testContext,
      pir,
      criterion,
      0,
      buildRuleProfile(rule, testerKeys),
      [{ id: source.internal_id, entityType: source.entity_type }],
      elements,
      metrics,
      { payloadDecidesNo: new Set([source.internal_id]) },
    );

    expect(new Set(result.keys())).toEqual(new Set([source.internal_id]));
  });

  it('a text operator in pir_filters on a container rule never decides from a payload', async () => {
    const entityToFlag = await createMalware(`${PREFIX} pir filters container entity to flag`);
    const report = await createEntity(testContext, ADMIN_USER, {
      name: `${PREFIX} pir filters report`,
      published: '2026-11-25T00:00:00.000Z',
      description: 'advances in quantum computing',
      objects: [entityToFlag.id],
    }, ENTITY_TYPE_CONTAINER_REPORT) as BasicStoreEntity;
    created.push(report);
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('container', buildFilters([['entity_type', [ENTITY_TYPE_CONTAINER_REPORT]]])),
      buildFilters([['description', ['quantum'], FilterOperator.Search]]),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(report.id)]);

    const result = await evaluate(
      pir,
      [{ id: entityToFlag.internal_id, entityType: entityToFlag.entity_type }],
      elements,
      metrics,
      { payloadDecidesNo: new Set([entityToFlag.internal_id]) },
    );

    expect([...result.keys()]).toEqual([entityToFlag.internal_id]);
  });

  it('a text operator in pir_filters on a relationship rule never decides from a payload', async () => {
    const source = await createMalware(`${PREFIX} pir filters relationship source`);
    const target = await createMalware(`${PREFIX} pir filters relationship target`);
    const relation = await createRelation(testContext, ADMIN_USER, {
      fromId: source.id,
      toId: target.id,
      relationship_type: 'variant-of',
      description: 'quantum computing link',
    }) as BasicStoreRelation;
    const { pir } = buildPir(
      [ENTITY_TYPE_MALWARE],
      buildRule('relationship', buildFilters([['entity_type', ['variant-of']]]), 'from'),
      buildFilters([['description', ['quantum'], FilterOperator.Search]]),
    );
    const metrics = newPirEngineMetrics(pir.id);
    const elements = toElements([await loadStix(relation.id)]);

    const result = await evaluate(pir, [{ id: source.internal_id, entityType: source.entity_type }], elements, metrics, { payloadDecidesNo: new Set([source.internal_id]) });

    expect([...result.keys()]).toEqual([source.internal_id]);
  });
});
