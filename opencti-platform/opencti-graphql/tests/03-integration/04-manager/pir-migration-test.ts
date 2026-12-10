import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById } from '../../../src/database/middleware';
import * as middlewareLoader from '../../../src/database/middleware-loader';
import { fullEntitiesList, fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import * as engine from '../../../src/database/engine';
import { elReplace } from '../../../src/database/engine';
import { resetCacheForEntity } from '../../../src/database/cache';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import * as connectorRabbitmq from '../../../src/modules/connector/connector-rabbitmq';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { logMigration } from '../../../src/config/conf';
import { deletePir, pirAdd, pirFlagElement } from '../../../src/modules/pir/pir-domain';
import { parsePir, updatePirInformationOnEntity } from '../../../src/modules/pir/pir-utils';
import { migratePirCriteriaAsRules, migratePirRescanAfterUpgrade } from '../../../src/modules/pir/pir-migration';
import { evaluatePirBatch } from '../../../src/modules/pir/engine/pir-engine';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { toPirDecisionInputs } from '../../../src/modules/pir/pir-decisions';
import { buildPirRuleProfiles, loadPirTesterKeys } from '../../../src/modules/pir/engine/pir-engine-rules';
import { newPirEngineMetrics } from '../../../src/modules/pir/engine/pir-engine-metrics';
import { parsePirForStream } from '../../../src/manager/pirManager';
import { PIR_MANAGER_USER, SYSTEM_USER } from '../../../src/utils/access';
import { type FilterGroup, FilterMode, FilterOperator, PirRuleKind, PirRelationshipSide, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_LOCATION_COUNTRY } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type PirInformation } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { DataEvent, SseEvent } from '../../../src/types/event';

const PREFIX = 'pir-migration';

const THREAT_ENTITY_TYPES_TO_FLAG = ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'];

/**
 * Build the filters the previous version of the front built for a criterion: a relationship type and a target.
 *
 * @param targetId The id of the target of the relationship.
 * @returns A filter group.
 */
const targetsFilters = (targetId: string): FilterGroup => ({
  mode: FilterMode.And,
  filters: [
    {
      key: ['entity_type'],
      values: ['targets'],
      operator: FilterOperator.Eq,
      mode: FilterMode.Or,
    },
    {
      key: ['toId'],
      values: [targetId],
      operator: FilterOperator.Eq,
      mode: FilterMode.Or,
    },
  ],
  filterGroups: [],
});

/**
 * Store the filters of a criterion as the previous version did, keys in another order than the copies held by the
 * explanations, so that only a canonical comparison matches them.
 *
 * @param targetId The id of the target of the relationship.
 * @returns The filters, as a JSON string.
 */
const storedTargetsFilters = (targetId: string): string => {
  const {
    mode,
    filters,
    filterGroups,
  } = targetsFilters(targetId);

  return JSON.stringify({
    filterGroups,
    filters: filters.map(({ key, values, operator, mode: filterMode }) => ({
      values,
      key,
      mode: filterMode,
      operator,
    })),
    mode,
  });
};

/**
 * Build an explanation as the previous version stored it: a copy of the criterion, filters stringified again.
 *
 * @param filters The filters of the matched criterion.
 * @param weight The weight of the matched criterion.
 * @param relationship The relationship that matched.
 * @returns The explanation.
 */
const legacyExplanation = (filters: FilterGroup, weight: number, relationship: BasicStoreRelation) => ({
  dependencies: [{
    element_id: relationship.id,
    author_id: null,
  }],
  criterion: {
    filters: JSON.stringify(filters),
    weight,
  },
});

/**
 * Read the events of the stream after a cursor.
 *
 * @param cursor The id of the last event already read.
 * @returns The events after the cursor.
 */
const readEventsSince = async (cursor: string): Promise<SseEvent<DataEvent>[]> => {
  const events: SseEvent<DataEvent>[] = [];
  await fetchStreamEventsRangeFromEventId<DataEvent>(
    cursor,
    (batch) => {
      events.push(...batch);
    },
    { streamBatchSize: 10000 },
  );

  return events;
};

/**
 * Load a PIR as stored.
 *
 * @param pirId The id of the PIR.
 * @returns The PIR.
 */
const loadPir = (pirId: string) => internalLoadById<BasicStoreEntityPir>(testContext, ADMIN_USER, pirId);

/**
 * List the in-pir relationships of a PIR.
 *
 * @param pirId The id of the PIR.
 * @returns The relationships.
 */
const listFlags = (pirId: string) => fullRelationsList<BasicStoreRelationPir>(
  testContext,
  ADMIN_USER,
  RELATION_IN_PIR,
  { toId: pirId },
);

/**
 * Find the in-pir relationship of a source.
 *
 * @param flags The in-pir relationships of a PIR.
 * @param source The flagged source.
 * @returns The relationship, if any.
 */
const flagOf = (flags: BasicStoreRelationPir[], source: BasicStoreEntity) => flags.find((flag) => flag.fromId === source.id);

/**
 * Read the information of an entity for a PIR.
 *
 * @param entity The entity.
 * @param pirId The id of the PIR.
 * @returns The information, if any.
 */
const pirInformationOf = async (entity: BasicStoreEntity, pirId: string) => {
  const loaded = await internalLoadById<BasicStoreEntity & { pir_information?: PirInformation[] }>(testContext, ADMIN_USER, entity.id);

  return (loaded.pir_information ?? []).find((information) => information.pir_id === pirId);
};

describe('Pir migration: migratePirCriteriaAsRules()', () => {
  const storedPirs: BasicStoreEntityPir[] = [];
  const createdEntities: [BasicStoreEntity, string][] = [];
  let france: BasicStoreEntity;
  let spain: BasicStoreEntity;
  let is1: BasicStoreEntity;
  let is2: BasicStoreEntity;
  let is3: BasicStoreEntity;
  let is4: BasicStoreEntity;
  let is1TargetsFrance: BasicStoreRelation;
  let is2TargetsFrance: BasicStoreRelation;
  let is2TargetsSpain: BasicStoreRelation;
  let is4TargetsSpain: BasicStoreRelation;
  let landscapePir: BasicStoreEntityPir;
  let noFlagPir: BasicStoreEntityPir;
  let emptyPir: BasicStoreEntityPir;
  let pirCount: number;
  let firstRun: Awaited<ReturnType<typeof migratePirCriteriaAsRules>>;
  let firstRunWarnings: string[];

  /**
   * Create an entity, deleted after the tests.
   *
   * @param name The name of the entity.
   * @param type The type of the entity.
   * @returns The entity.
   */
  const addEntity = async (name: string, type: string): Promise<BasicStoreEntity> => {
    const entity = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} ${name}` }, type);
    createdEntities.push([entity, type]);

    return entity;
  };

  /**
   * Create a targets relationship.
   *
   * @param from The source.
   * @param to The target.
   * @returns The relationship.
   */
  const addTargets = (from: BasicStoreEntity, to: BasicStoreEntity) => createRelation(testContext, ADMIN_USER, {
    fromId: from.id,
    toId: to.id,
    relationship_type: 'targets',
  });

  /**
   * Create a PIR, then overwrite its criteria with raw criteria of the previous version, bypassing the validation.
   *
   * @param name The name of the PIR.
   * @param pirType The type of the PIR.
   * @param legacyCriteria The criteria, as the previous version stored them.
   * @param keepCurrentCriterion True to keep the criterion of the current version the PIR is created with, after the
   * criteria of the previous version.
   * @returns The PIR, as stored.
   */
  const addLegacyPir = async (
    name: string,
    pirType: PirType,
    legacyCriteria: { filters: string; weight: number }[],
    keepCurrentCriterion = false,
  ): Promise<BasicStoreEntityPir> => {
    const created = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} ${name}`,
      pir_type: pirType,
      pir_rescan_days: 0,
      pir_filters: {
        mode: FilterMode.And,
        filters: [],
        filterGroups: [],
      },
      pir_criteria: [{
        name: 'placeholder',
        weight: 1,
        entity_types_to_flag: [ENTITY_TYPE_INTRUSION_SET],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Relationship,
          relationship_side: PirRelationshipSide.From,
          filters: targetsFilters(france.id),
        }],
      }],
    }) as BasicStoreEntityPir;
    const stored = await loadPir(created.id);
    storedPirs.push(stored);
    const pirCriteria = keepCurrentCriterion
      ? [...legacyCriteria, ...stored.pir_criteria]
      : legacyCriteria;
    await elReplace(testContext, stored._index, stored.internal_id, { doc: { pir_criteria: pirCriteria } });

    return loadPir(created.id);
  };

  /**
   * Create a PIR of the current version, deleted after the tests: one criterion, targets France, weight 1.
   *
   * @param name The name of the PIR.
   * @returns The PIR, as stored.
   */
  const addCurrentPir = async (name: string): Promise<BasicStoreEntityPir> => {
    const created = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} ${name}`,
      pir_type: PirType.ThreatCustom,
      pir_rescan_days: 0,
      pir_filters: {
        mode: FilterMode.And,
        filters: [],
        filterGroups: [],
      },
      pir_criteria: [{
        name: 'targets France',
        weight: 1,
        entity_types_to_flag: [ENTITY_TYPE_INTRUSION_SET],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Relationship,
          relationship_side: PirRelationshipSide.From,
          filters: targetsFilters(france.id),
        }],
      }],
    }) as BasicStoreEntityPir;
    const stored = await loadPir(created.id);
    storedPirs.push(stored);

    return stored;
  };

  /**
   * Flag a source as the previous version did: an in-pir relationship holding copies of the criteria, and the score
   * on the source.
   *
   * @param pir The PIR.
   * @param source The flagged source.
   * @param explanations The explanations, as the previous version stored them.
   * @param score The score of the source.
   */
  const addLegacyFlag = async (
    pir: BasicStoreEntityPir,
    source: BasicStoreEntity,
    explanations: ReturnType<typeof legacyExplanation>[],
    score: number,
  ) => {
    await createRelation(testContext, ADMIN_USER, {
      relationship_type: RELATION_IN_PIR,
      fromId: source.id,
      toId: pir.id,
      pir_explanation: explanations,
      pir_score: score,
    });
    await updatePirInformationOnEntity(testContext, ADMIN_USER, source.id, pir.id, score);
  };

  /**
   * Read what the migration may change: the criteria of the PIRs, the flags of the landscape PIR and the
   * information of the flagged entities.
   *
   * @returns The documents, without the dates of the information.
   */
  const snapshot = async () => ({
    criteria: await Promise.all(storedPirs.map(async (pir) => (await loadPir(pir.id)).pir_criteria)),
    flags: (await listFlags(landscapePir.id))
      .map(({ fromId, pir_explanation, pir_score }) => ({
        fromId,
        pir_explanation,
        pir_score,
      }))
      .sort((flag1, flag2) => flag1.fromId.localeCompare(flag2.fromId)),
    information: await Promise.all([is1, is2, is3, is4].map((entity) => pirInformationOf(entity, landscapePir.id))),
  });

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    france = await addEntity('France', ENTITY_TYPE_LOCATION_COUNTRY);
    spain = await addEntity('Spain', ENTITY_TYPE_LOCATION_COUNTRY);
    const germany = await addEntity('Germany', ENTITY_TYPE_LOCATION_COUNTRY);
    is1 = await addEntity('IS1', ENTITY_TYPE_INTRUSION_SET);
    is2 = await addEntity('IS2', ENTITY_TYPE_INTRUSION_SET);
    is3 = await addEntity('IS3', ENTITY_TYPE_INTRUSION_SET);
    is4 = await addEntity('IS4', ENTITY_TYPE_INTRUSION_SET);
    is1TargetsFrance = await addTargets(is1, france);
    is2TargetsFrance = await addTargets(is2, france);
    is2TargetsSpain = await addTargets(is2, spain);
    const is3TargetsGermany = await addTargets(is3, germany);
    is4TargetsSpain = await addTargets(is4, spain);
    const is4TargetsGermany = await addTargets(is4, germany);

    // A threat landscape PIR: targets France (1), targets Spain (2), and France again (1).
    landscapePir = await addLegacyPir('landscape', PirType.ThreatLandscape, [
      {
        filters: storedTargetsFilters(france.id),
        weight: 1,
      },
      {
        filters: storedTargetsFilters(spain.id),
        weight: 2,
      },
      {
        filters: storedTargetsFilters(france.id),
        weight: 1,
      },
    ]);
    noFlagPir = await addLegacyPir('without flag, mixed criteria', PirType.ThreatCustom, [{
      filters: storedTargetsFilters(spain.id),
      weight: 1,
    }], true);
    emptyPir = await addLegacyPir('without criteria', PirType.ThreatCustom, []);

    // IS1 matched both France criteria: the previous version kept one copy per criterion.
    await addLegacyFlag(landscapePir, is1, [
      legacyExplanation(targetsFilters(france.id), 1, is1TargetsFrance),
      legacyExplanation(targetsFilters(france.id), 1, is1TargetsFrance),
    ], 25);
    await addLegacyFlag(landscapePir, is2, [
      legacyExplanation(targetsFilters(france.id), 1, is2TargetsFrance),
      legacyExplanation(targetsFilters(spain.id), 2, is2TargetsSpain),
    ], 75);
    // The copies on Germany match no criterion, and three criteria share the type targets.
    await addLegacyFlag(landscapePir, is3, [
      legacyExplanation(targetsFilters(germany.id), 1, is3TargetsGermany),
    ], 25);
    await addLegacyFlag(landscapePir, is4, [
      legacyExplanation(targetsFilters(spain.id), 2, is4TargetsSpain),
      legacyExplanation(targetsFilters(germany.id), 1, is4TargetsGermany),
    ], 75);

    pirCount = (await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_PIR])).length;
    const warnSpy = vi.spyOn(logMigration, 'warn');
    try {
      firstRun = await migratePirCriteriaAsRules(testContext, SYSTEM_USER);
      firstRunWarnings = warnSpy.mock.calls.map(([warning]) => String(warning));
    } finally {
      warnSpy.mockRestore();
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
  });

  afterAll(async () => {
    try {
      for (const storedPir of storedPirs) {
        await deletePir(testContext, ADMIN_USER, storedPir.id);
      }
      resetCacheForEntity(ENTITY_TYPE_PIR);
      // Deleting the entities deletes their relationships.
      for (const [entity, type] of createdEntities) {
        await deleteElementById(testContext, ADMIN_USER, entity.id, type);
      }
    } finally {
      vi.restoreAllMocks();
    }
  });

  it('counts the migrated PIRs, the rewritten flags and the dropped explanations', () => {
    expect(firstRun).toEqual({
      pirs: 2,
      skipped: pirCount - 2,
      flags: 4,
      dropped: 2,
    });
  });

  it('converts each criterion to a named relationship rule keeping the stored filters', async () => {
    const migrated = await loadPir(landscapePir.id);

    expect(migrated.pir_criteria).toEqual([
      {
        id: expect.any(String),
        name: `targets ${PREFIX} France`,
        weight: 1,
        entity_types_to_flag: THREAT_ENTITY_TYPES_TO_FLAG,
        mode: 'and',
        rules: [{
          kind: 'relationship',
          relationship_side: 'from',
          filters: storedTargetsFilters(france.id),
        }],
      },
      {
        id: expect.any(String),
        name: `targets ${PREFIX} Spain`,
        weight: 2,
        entity_types_to_flag: THREAT_ENTITY_TYPES_TO_FLAG,
        mode: 'and',
        rules: [{
          kind: 'relationship',
          relationship_side: 'from',
          filters: storedTargetsFilters(spain.id),
        }],
      },
      {
        id: expect.any(String),
        name: `targets ${PREFIX} France`,
        weight: 1,
        entity_types_to_flag: THREAT_ENTITY_TYPES_TO_FLAG,
        mode: 'and',
        rules: [{
          kind: 'relationship',
          relationship_side: 'from',
          filters: storedTargetsFilters(france.id),
        }],
      },
    ]);
    expect(new Set(migrated.pir_criteria.map((criterion) => criterion.id)).size).toBe(3);
  });

  it('migrates a PIR without flag, keeping its criterion of the current version, and a PIR without criteria', async () => {
    const migratedNoFlag = await loadPir(noFlagPir.id);
    const migratedEmpty = await loadPir(emptyPir.id);

    expect(migratedNoFlag.pir_criteria).toEqual([
      {
        id: expect.any(String),
        name: `targets ${PREFIX} Spain`,
        weight: 1,
        entity_types_to_flag: ['Stix-Core-Object'],
        mode: 'and',
        rules: [{
          kind: 'relationship',
          relationship_side: 'from',
          filters: storedTargetsFilters(spain.id),
        }],
      },
      noFlagPir.pir_criteria[1],
    ]);
    expect(noFlagPir.pir_criteria[1]).toMatchObject({ name: 'placeholder' });
    expect(migratedEmpty.pir_criteria).toEqual([]);
  });

  it('maps the explanations to criterion ids, the France copies to the first France criterion', async () => {
    const [franceCriterion, spainCriterion] = (await loadPir(landscapePir.id)).pir_criteria;
    const flags = await listFlags(landscapePir.id);

    expect(flagOf(flags, is1)?.pir_explanation).toEqual([{
      criterion: { id: franceCriterion.id },
      dependencies: [{
        element_id: is1TargetsFrance.id,
        author_id: null,
      }],
    }]);
    expect(flagOf(flags, is2)?.pir_explanation).toEqual([
      {
        criterion: { id: franceCriterion.id },
        dependencies: [{
          element_id: is2TargetsFrance.id,
          author_id: null,
        }],
      },
      {
        criterion: { id: spainCriterion.id },
        dependencies: [{
          element_id: is2TargetsSpain.id,
          author_id: null,
        }],
      },
    ]);
    expect(flagOf(flags, is1)?.pir_score).toBe(25);
    expect(flagOf(flags, is2)?.pir_score).toBe(75);
    expect((await pirInformationOf(is1, landscapePir.id))?.pir_score).toBe(25);
    expect((await pirInformationOf(is2, landscapePir.id))?.pir_score).toBe(75);
  });

  it('drops the explanations matching no criterion, keeping the flags and their scores', async () => {
    const [, spainCriterion] = (await loadPir(landscapePir.id)).pir_criteria;
    const flags = await listFlags(landscapePir.id);

    // IS3 has nothing left: its flag stays, its score is the one the next evaluation of the PIR rewrites.
    expect(flagOf(flags, is3)?.pir_explanation).toEqual([]);
    expect(flagOf(flags, is3)?.pir_score).toBe(25);
    expect((await pirInformationOf(is3, landscapePir.id))?.pir_score).toBe(25);
    // IS4 keeps Spain only, with its score.
    expect(flagOf(flags, is4)?.pir_explanation).toEqual([{
      criterion: { id: spainCriterion.id },
      dependencies: [{
        element_id: is4TargetsSpain.id,
        author_id: null,
      }],
    }]);
    expect(flagOf(flags, is4)?.pir_score).toBe(75);
    expect((await pirInformationOf(is4, landscapePir.id))?.pir_score).toBe(75);
  });

  it('warns about each flag losing explanations', () => {
    const dropWarnings = firstRunWarnings.filter((warning) => warning.includes('match no criterion'));

    expect(dropWarnings).toHaveLength(2);
    expect(dropWarnings.some((warning) => warning.includes(landscapePir.id) && warning.includes(is3.id))).toBe(true);
    expect(dropWarnings.some((warning) => warning.includes(landscapePir.id) && warning.includes(is4.id))).toBe(true);
  });

  it('changes nothing when run a second time', async () => {
    const before = await snapshot();

    const secondRun = await migratePirCriteriaAsRules(testContext, SYSTEM_USER);

    expect(secondRun).toEqual({
      pirs: 0,
      skipped: pirCount,
      flags: 0,
      dropped: 0,
    });
    expect(await snapshot()).toEqual(before);
  });

  it('keeps flagging new matches with the manager', async () => {
    const migrated = await loadPir(landscapePir.id);
    const parsed = parsePirForStream(migrated);
    expect(parsed).not.toBeNull();
    const [franceCriterion, , duplicateFranceCriterion] = migrated.pir_criteria;

    const cursor = (await fetchStreamInfo()).lastEventId;
    const is5 = await addEntity('IS5', ENTITY_TYPE_INTRUSION_SET);
    const is5TargetsFrance = await addTargets(is5, france);
    const parsedMigrated = parsePir(migrated);
    const decisions = await evaluatePirBatch(
      testContext,
      parsedMigrated,
      buildPirRuleProfiles(parsedMigrated, await loadPirTesterKeys(testContext)),
      await readEventsSince(cursor),
      newPirEngineMetrics(migrated.id),
    );
    const decision = decisions.find((pirDecision) => pirDecision.sourceId === is5.id);
    expect(decision?.flag.map((explanation) => explanation.criterion.id).sort())
      .toEqual([franceCriterion.id, duplicateFranceCriterion.id].sort());

    await pirApplyDecisions(
      testContext,
      PIR_MANAGER_USER,
      migrated.id,
      toPirDecisionInputs([decision!]),
    );
    const is5Flag = flagOf(await listFlags(landscapePir.id), is5);
    expect(is5Flag?.pir_score).toBe(50);
    expect(is5Flag?.pir_explanation.flatMap((explanation) => explanation.dependencies.map((dependency) => dependency.element_id)))
      .toEqual([is5TargetsFrance.id, is5TargetsFrance.id]);
  });

  it('adds the dependency of a flag message of the previous format', async () => {
    const [, spainCriterion] = (await loadPir(landscapePir.id)).pir_criteria;
    const is1TargetsSpain = await addTargets(is1, spain);

    await pirFlagElement(testContext, PIR_MANAGER_USER, landscapePir.id, {
      sourceId: is1.id,
      relationshipId: is1TargetsSpain.id,
      matchingCriteria: [{
        filters: targetsFilters(spain.id),
        weight: 2,
      }],
    });

    const is1Flag = flagOf(await listFlags(landscapePir.id), is1);
    expect(is1Flag?.pir_explanation.find((explanation) => explanation.criterion.id === spainCriterion.id)?.dependencies)
      .toEqual([{ element_id: is1TargetsSpain.id }]);
    expect(is1Flag?.pir_score).toBe(75);
  });

  it('converts the flags of the previous version of a PIR whose criteria are already converted, the PIR counted as skipped', async () => {
    // A run interrupted after the criteria were written: the flags still hold copies of the criteria.
    const pir = await addCurrentPir('criteria converted, flags not');
    const [criterion] = pir.pir_criteria;
    const is6 = await addEntity('IS6', ENTITY_TYPE_INTRUSION_SET);
    const is6TargetsFrance = await addTargets(is6, france);
    await addLegacyFlag(pir, is6, [legacyExplanation(targetsFilters(france.id), 1, is6TargetsFrance)], 100);
    const currentPirCount = (await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_PIR])).length;

    const run = await migratePirCriteriaAsRules(testContext, SYSTEM_USER);

    expect(run).toEqual({
      pirs: 0,
      skipped: currentPirCount,
      flags: 1,
      dropped: 0,
    });
    const is6Flag = flagOf(await listFlags(pir.id), is6);
    expect(is6Flag?.pir_explanation).toEqual([{
      criterion: { id: criterion.id },
      dependencies: [{
        element_id: is6TargetsFrance.id,
        author_id: null,
      }],
    }]);
    expect(is6Flag?.pir_score).toBe(100);
  });

  it('migrates a PIR holding a criterion whose filters cannot be read, keeping them as they are', async () => {
    const pir = await addLegacyPir('unreadable criterion', PirType.ThreatCustom, [
      {
        filters: 'not json',
        weight: 1,
      },
      {
        filters: storedTargetsFilters(france.id),
        weight: 1,
      },
    ]);
    await addLegacyFlag(pir, is1, [
      legacyExplanation(targetsFilters(france.id), 1, is1TargetsFrance),
      {
        dependencies: [{
          element_id: is1TargetsFrance.id,
          author_id: null,
        }],
        criterion: {
          filters: 'not json',
          weight: 1,
        },
      },
    ], 100);
    const currentPirCount = (await fullEntitiesList(testContext, ADMIN_USER, [ENTITY_TYPE_PIR])).length;

    const run = await migratePirCriteriaAsRules(testContext, SYSTEM_USER);

    expect(run).toEqual({
      pirs: 1,
      skipped: currentPirCount - 1,
      flags: 1,
      dropped: 1,
    });
    const migrated = await loadPir(pir.id);
    const [unreadableCriterion, franceCriterion] = migrated.pir_criteria;
    expect(unreadableCriterion).toMatchObject({
      name: 'Criterion 1',
      weight: 1,
      rules: [{
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.From,
        filters: 'not json',
      }],
    });
    expect(franceCriterion.name).toBe(`targets ${france.name}`);
    // No explanation is matched against the unreadable criterion: its copy is dropped.
    const is1Flag = flagOf(await listFlags(pir.id), is1);
    expect(is1Flag?.pir_explanation).toEqual([{
      criterion: { id: franceCriterion.id },
      dependencies: [{
        element_id: is1TargetsFrance.id,
        author_id: null,
      }],
    }]);
    expect(is1Flag?.pir_score).toBe(100);
  });

  it('converts the flags of a PIR page by page, one bulk per page', async () => {
    const pir = await addCurrentPir('flags on several pages');
    const [criterion] = pir.pir_criteria;
    const sources = [is1, is2, is3, is4];
    // The migration only reads the id of a dependency: the same relationship is enough for every flag.
    for (const source of sources) {
      await addLegacyFlag(pir, source, [legacyExplanation(targetsFilters(france.id), 1, is1TargetsFrance)], 100);
    }
    const originalRelationsList = middlewareLoader.fullRelationsList;
    const listSpy = vi.spyOn(middlewareLoader, 'fullRelationsList').mockImplementation((context, user, type, args) => {
      return originalRelationsList(context, user, type, {
        ...args,
        first: 3,
      });
    });
    const bulkSpy = vi.spyOn(engine, 'elBulk');
    let run: Awaited<ReturnType<typeof migratePirCriteriaAsRules>>;
    try {
      run = await migratePirCriteriaAsRules(testContext, SYSTEM_USER);
    } finally {
      listSpy.mockRestore();
    }
    const flagBulkSizes = bulkSpy.mock.calls
      .map(([, { body }]) => body as object[])
      .filter((body) => body.some((operation) => 'doc' in operation && 'pir_explanation' in (operation.doc as object)))
      .map((body) => body.length / 2);
    bulkSpy.mockRestore();

    expect(run.flags).toBe(4);
    expect(flagBulkSizes).toEqual([3, 1]);
    const flags = await listFlags(pir.id);
    expect(flags).toHaveLength(sources.length);
    for (const source of sources) {
      expect(flagOf(flags, source)?.pir_explanation).toEqual([{
        criterion: { id: criterion.id },
        dependencies: [{
          element_id: is1TargetsFrance.id,
          author_id: null,
        }],
      }]);
    }
  });
});

describe('Pir migration: migratePirRescanAfterUpgrade()', () => {
  const pirIds: string[] = [];

  /**
   * Create a PIR, deleted after the tests.
   *
   * @param name The name of the PIR.
   * @param rescanDays The number of days to rescan.
   * @returns The PIR, as stored.
   */
  const addRescanPir = async (name: string, rescanDays: number): Promise<BasicStoreEntityPir> => {
    const created = await pirAdd(testContext, ADMIN_USER, {
      name: `${PREFIX} ${name}`,
      pir_type: PirType.ThreatCustom,
      pir_rescan_days: rescanDays,
      pir_filters: {
        mode: FilterMode.And,
        filters: [],
        filterGroups: [],
      },
      pir_criteria: [{
        name: 'targets anything',
        weight: 1,
        entity_types_to_flag: [ENTITY_TYPE_INTRUSION_SET],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Relationship,
          relationship_side: PirRelationshipSide.From,
          filters: targetsFilters('any'),
        }],
      }],
    }) as BasicStoreEntityPir;
    pirIds.push(created.id);

    return loadPir(created.id);
  };

  beforeAll(() => {
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
  });

  afterAll(async () => {
    try {
      for (const pirId of pirIds) {
        await deletePir(testContext, ADMIN_USER, pirId);
      }
      resetCacheForEntity(ENTITY_TYPE_PIR);
    } finally {
      vi.restoreAllMocks();
    }
  });

  it('the upgrade migration gives every pir a pending upgrade scan and keeps its live cursor', async () => {
    const withDays = await addRescanPir('upgrade with days', 7);
    const withoutDays = await addRescanPir('upgrade without days', 0);

    await migratePirRescanAfterUpgrade(testContext, SYSTEM_USER);

    const DAY_MS = 24 * 3600 * 1000;
    for (const [before, days] of [[withDays, 7], [withoutDays, 0]] as const) {
      const after = await loadPir(before.id);
      const state = JSON.parse(after.pir_rescan as string);
      expect(state.status).toBe('pending');
      expect(state.period_start).toBe(new Date(new Date(before.created_at).getTime() - days * DAY_MS).toISOString());
      expect(state.checked).toBe(0);
      expect(after.lastEventId).toBe(before.lastEventId);
    }
  });

  it('goes on and marks every pir when the queues of one pir cannot be purged', async () => {
    const first = await addRescanPir('purge failure first', 3);
    const second = await addRescanPir('purge failure second', 3);
    const purgedIds: string[] = [];
    const purgeSpy = vi.spyOn(connectorRabbitmq, 'purgeConnectorQueues').mockImplementation(async (connector) => {
      purgedIds.push(connector.id);
      if (connector.id === first.id) {
        throw new Error('queue not found');
      }
    });
    try {
      await migratePirRescanAfterUpgrade(testContext, SYSTEM_USER);
    } finally {
      purgeSpy.mockRestore();
    }

    expect(purgedIds).toContain(first.id);
    expect(purgedIds).toContain(second.id);
    for (const pir of [first, second]) {
      const state = JSON.parse((await loadPir(pir.id)).pir_rescan as string);
      expect(state.status).toBe('pending');
    }
  });
});
