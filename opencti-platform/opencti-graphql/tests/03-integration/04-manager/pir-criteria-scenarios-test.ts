import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createInferredRelation, createRelation, deleteElementById, idVocabulary, updateAttribute } from '../../../src/database/middleware';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { resetCacheForEntity } from '../../../src/database/cache';
import { fetchStreamEventsRangeFromEventId, fetchStreamInfo } from '../../../src/database/stream/stream-handler';
import * as rabbitmq from '../../../src/database/rabbitmq';
import { addLabel } from '../../../src/domain/label';
import { addVocabulary } from '../../../src/modules/vocabulary/vocabulary-domain';
import { ENTITY_TYPE_VOCABULARY } from '../../../src/modules/vocabulary/vocabulary-types';
import { stixDomainObjectAddRelation, stixDomainObjectDeleteRelation, stixDomainObjectPirInformation } from '../../../src/domain/stixDomainObject';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { processStreamEventsForPir } from '../../../src/manager/pirManager';
import { toPirDecisionInputs } from '../../../src/modules/pir/pir-decisions';
import { evaluatePirBatch, type PirDecision } from '../../../src/modules/pir/engine/pir-engine';
import { buildPirRuleProfiles, loadPirTesterKeys } from '../../../src/modules/pir/engine/pir-engine-rules';
import { newPirEngineMetrics } from '../../../src/modules/pir/engine/pir-engine-metrics';
import { runPirScan } from '../../../src/modules/pir/rescan/pir-rescan';
import { newPirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-state';
import { createRuleContent } from '../../../src/rules/rules-utils';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import {
  type FilterGroup,
  FilterMode,
  FilterOperator,
  type PirCriterionInput,
  type PirDecisionInput,
  PirRuleKind,
  PirRelationshipSide,
  PirType,
  VocabularyCategory,
} from '../../../src/generated/graphql';
import {
  ENTITY_TYPE_ATTACK_PATTERN,
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_CONTAINER_REPORT,
  ENTITY_TYPE_IDENTITY_SECTOR,
  ENTITY_TYPE_IDENTITY_SYSTEM,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_LOCATION_COUNTRY,
  ENTITY_TYPE_MALWARE,
  ENTITY_TYPE_THREAT_ACTOR_GROUP,
} from '../../../src/schema/stixDomainObject';
import { ABSTRACT_STIX_DOMAIN_OBJECT, ENTITY_TYPE_THREAT_ACTOR } from '../../../src/schema/general';
import { ENTITY_TYPE_VULNERABILITY } from '../../../src/modules/vulnerability/vulnerability-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../src/modules/organization/organization-types';
import { ENTITY_SOFTWARE } from '../../../src/schema/stixCyberObservable';
import { ENTITY_TYPE_LABEL } from '../../../src/schema/stixMetaObject';
import { RELATION_OBJECT, RELATION_OBJECT_LABEL } from '../../../src/schema/stixRefRelationship';
import { IS_INFERRED_FILTER } from '../../../src/utils/filtering/filtering-constants';
import { STIX_EXT_OCTI } from '../../../src/types/stix-2-1-extensions';
import { type BasicStoreEntityPir, type BasicStoreRelationPir, ENTITY_TYPE_PIR, type ParsedPir } from '../../../src/modules/pir/pir-types';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { DataEvent, SseEvent } from '../../../src/types/event';

// Unique per file: the fixtures never upsert onto the data of the other integration files.
const PREFIX = 'pir-criteria-scenarios';

// The id of a platform rule, to store an inferred relationship as the rule engine does.
const INFERENCE_RULE_ID = 'attribution_targets';

type FilterSpec = [string, unknown[], FilterOperator?];

/**
 * A PIR under test: as stored, parsed, the id of the last stream event the manager read for it, and the input it was
 * created from (to create the same PIR again, for the rescan).
 */
interface ManagedPir {
  stored: BasicStoreEntityPir;
  pir: ParsedPir;
  cursor: string;
  input: {
    name: string;
    criteria: PirCriterionInput[];
    pirFilters: FilterGroup;
    startCursor: string;
  };
}

/** A PIR operation pushed to the queue by the manager: pir_apply_decisions and its entries. */
interface PushedOperation {
  operation: string;
  input: PirDecisionInput[];
}

/** What the pirInformation resolver gives for an entity and a PIR. */
interface PirInformation {
  pir_score?: number;
  pir_explanation: { criterion: { id: string } }[];
}

/**
 * Build a filter group whose filters are combined with a mode, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @param mode How the filters combine.
 * @returns A filter group.
 */
const buildFilters = (filters: FilterSpec[], mode = FilterMode.And): FilterGroup => ({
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
 * Build a regardingOf filter.
 *
 * @param relationshipType The relationship type.
 * @param ids The ids of the related entities.
 * @returns The filter, as [key, values, operator].
 */
const regardingOf = (relationshipType: string, ids: string[]): FilterSpec => [
  'regardingOf',
  [
    {
      key: 'relationship_type',
      values: [relationshipType],
    },
    {
      key: 'id',
      values: ids,
    },
  ],
];

/**
 * Build an entity rule.
 *
 * @param filters The filters of the rule.
 * @returns The rule input.
 */
const entityRule = (filters: FilterGroup): PirCriterionInput['rules'][number] => ({
  kind: PirRuleKind.Entity,
  filters,
});

/**
 * Build a relationship rule.
 *
 * @param relationshipSide The end of the relationship the entity to flag is.
 * @param filters The filters of the rule.
 * @returns The rule input.
 */
const relationshipRule = (relationshipSide: PirRelationshipSide, filters: FilterGroup): PirCriterionInput['rules'][number] => ({
  kind: PirRuleKind.Relationship,
  relationship_side: relationshipSide,
  filters,
});

/**
 * Build a criterion input with a weight of 1.
 *
 * @param name The name of the criterion.
 * @param entityTypesToFlag The entity types to flag of the criterion.
 * @param rules The rules of the criterion.
 * @param mode How the rules combine.
 * @returns The criterion input.
 */
const buildCriterion = (
  name: string,
  entityTypesToFlag: string[],
  rules: PirCriterionInput['rules'],
  mode = FilterMode.And,
): PirCriterionInput => ({
  name: `${PREFIX} ${name}`,
  weight: 1,
  entity_types_to_flag: entityTypesToFlag,
  mode,
  rules,
});

/**
 * Read the stream events published after a cursor.
 *
 * @param cursor The id of the last event already read.
 * @returns The events after the cursor, in stream order.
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
 * Get the id of the last event of the stream.
 *
 * @returns The stream cursor.
 */
const currentCursor = async (): Promise<string> => (await fetchStreamInfo()).lastEventId;

/**
 * Read the PIR operations pushed to the queue, from the calls of a spy on pushBundleToWorker.
 *
 * @param pushSpy The spy.
 * @returns The operation and the input of each pushed bundle, in push order.
 */
const pushedOperations = (pushSpy: { mock: { calls: unknown[][] } }): PushedOperation[] => pushSpy.mock.calls.map((call) => {
  const message = call[3] as { content: string };
  const bundle = JSON.parse(Buffer.from(message.content, 'base64').toString('utf-8'));
  const [pirObject] = bundle.objects;

  return {
    operation: pirObject.extensions[STIX_EXT_OCTI].opencti_operation,
    input: pirObject.input,
  };
});

/**
 * Read the decisions pushed to the queue: the entries of every pir_apply_decisions message, in push order.
 *
 * @param operations The pushed operations.
 * @returns The entries of all the pushed messages, flattened.
 */
const decisionEntriesOf = (operations: PushedOperation[]): PirDecisionInput[] => operations
  .filter(({ operation }) => operation === 'pir_apply_decisions')
  .flatMap(({ input }) => input);

/**
 * Run the manager on a PIR: evaluate the stream events since its cursor with the batch handler of the manager, then
 * apply the pushed messages as the worker does. The cursor of the PIR moves to the last event read.
 *
 * @param managed The PIR.
 * @returns The pushed decision entries.
 */
const runManager = async (managed: ManagedPir): Promise<PirDecisionInput[]> => {
  const events = await readEventsSince(managed.cursor);
  if (events.length > 0) {
    // eslint-disable-next-line no-param-reassign
    managed.cursor = events[events.length - 1].id;
  }

  const pushSpy = vi.spyOn(rabbitmq, 'pushBundleToWorker').mockResolvedValue(true as never);
  let operations: PushedOperation[];
  try {
    const profiles = buildPirRuleProfiles(managed.pir, await loadPirTesterKeys(testContext));
    await processStreamEventsForPir(testContext, managed.stored, managed.pir, profiles)(events);
    operations = pushedOperations(pushSpy);
  } finally {
    pushSpy.mockRestore();
  }

  for (const { input } of operations) {
    await pirApplyDecisions(
      testContext,
      PIR_MANAGER_USER,
      managed.pir.id,
      input,
    );
  }

  return decisionEntriesOf(operations);
};

// The start of the period the rescans of this file cover: all time. Every entity compared is created by its scenario,
// so the period gates nothing here (pir-rescan-test covers it), and no date is read from a clock: a start taken from
// the stream (Redis time) or from the test (Node time) could fall after the dates of the data if the clocks differ.
const RESCAN_PERIOD_START = new Date(0).toISOString();

/**
 * Run the rescan of a PIR over all time, and apply what it publishes as the worker does. The stream is not read: the
 * scan reads Elasticsearch only.
 *
 * @param managed The PIR.
 * @param beforeApply Called with the entries of each publish, before they are applied: to change the data while the
 * scan runs.
 * @returns The published decision entries.
 */
const runRescan = async (
  managed: ManagedPir,
  beforeApply?: (inputs: PirDecisionInput[]) => Promise<void>,
): Promise<PirDecisionInput[]> => {
  const published: PirDecisionInput[] = [];
  const state = {
    ...newPirRescanState(RESCAN_PERIOD_START),
    status: 'running' as const,
  };
  const { stopped } = await runPirScan(testContext, managed.pir, state, {
    publish: async (inputs) => {
      published.push(...inputs);
      await beforeApply?.(inputs);
      await pirApplyDecisions(testContext, PIR_MANAGER_USER, managed.pir.id, inputs);

      return 1;
    },
    save: async () => {},
    shouldStop: async () => false,
  });
  expect(stopped).toBe(false);

  return published;
};

/**
 * Read what the pirInformation resolver gives for an entity and a PIR.
 *
 * @param managed The PIR.
 * @param entity The entity.
 * @returns The score and the explanations of the entity in the PIR.
 */
const pirInformationOf = async (managed: ManagedPir, entity: BasicStoreEntity): Promise<PirInformation> => {
  const loaded = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, entity.id);

  return stixDomainObjectPirInformation(testContext, ADMIN_USER, loaded, managed.pir.id);
};

/**
 * Assert that an entity is flagged in a PIR with a score and the explanations of some criteria.
 *
 * @param managed The PIR.
 * @param entity The entity.
 * @param criterionIds The ids of the criteria explaining the flag.
 * @param score The expected score.
 */
const expectFlagged = async (managed: ManagedPir, entity: BasicStoreEntity, criterionIds: string[], score = 100) => {
  const information = await pirInformationOf(managed, entity);

  expect(information.pir_score).toBe(score);
  expect(information.pir_explanation.map((explanation) => explanation.criterion.id).sort()).toEqual([...criterionIds].sort());
};

/**
 * Assert that an entity is not flagged in a PIR.
 *
 * @param managed The PIR.
 * @param entity The entity.
 */
const expectNotFlagged = async (managed: ManagedPir, entity: BasicStoreEntity) => {
  const information = await pirInformationOf(managed, entity);

  expect(information.pir_score).toBeUndefined();
  expect(information.pir_explanation).toEqual([]);
};

/**
 * List the dependencies of the explanations flagged for a source by the pushed entries.
 *
 * @param entries The pushed entries.
 * @param sourceId The internal id of the source.
 * @returns The element ids of the dependencies, as a set.
 */
const flaggedDependencies = (entries: PirDecisionInput[], sourceId: string) => {
  const flags = entries.filter((entry) => entry.sourceId === sourceId && entry.explanations.length > 0);
  expect(flags).toHaveLength(1);

  return new Set(flags[0].explanations.flatMap((explanation) => explanation.dependencies.map((dependency) => dependency.element_id)));
};

/**
 * List the sources the pushed entries flag, or unflag.
 *
 * @param entries The pushed entries.
 * @param kind flag: the entries holding explanations; unflag: the entries holding criteria to unflag.
 * @returns The source ids, as a set.
 */
const sourcesOf = (entries: PirDecisionInput[], kind: 'flag' | 'unflag') => new Set(
  entries
    .filter((entry) => (kind === 'flag'
      ? entry.explanations.length > 0
      : entry.unflagCriterionIds.length > 0))
    .map((entry) => entry.sourceId),
);

describe('Pir manager: criteria scenarios and scoring', () => {
  const storedPirs: BasicStoreEntityPir[] = [];
  const created: [string, string][] = [];
  // Numbers the PIRs created for a rescan, as names are unique.
  let rescanCount = 0;

  /**
   * Create an entity as the admin, deleted after the tests.
   *
   * @param type The entity type.
   * @param input The input of the entity.
   * @returns The entity.
   */
  const create = async (type: string, input: Record<string, unknown>): Promise<BasicStoreEntity> => {
    const entity = await createEntity(testContext, ADMIN_USER, input, type) as BasicStoreEntity;
    created.push([entity.id, type]);

    return entity;
  };

  /**
   * Create a relationship as the admin (deleted with its ends after the tests).
   *
   * @param from The source entity.
   * @param relationshipType The relationship type.
   * @param to The target entity.
   * @param input More attributes of the relationship.
   * @returns The relationship.
   */
  const relate = (
    from: BasicStoreEntity,
    relationshipType: string,
    to: BasicStoreEntity,
    input: Record<string, unknown> = {},
  ): Promise<BasicStoreRelation> => createRelation(
    testContext,
    ADMIN_USER,
    {
      fromId: from.id,
      toId: to.id,
      relationship_type: relationshipType,
      ...input,
    },
  );

  /**
   * Create a THREAT_CUSTOM PIR, deleted after the tests. Its cursor is set to a cursor read before the data of the
   * test, as the look-back of a PIR would replay them.
   *
   * @param name The name of the PIR.
   * @param criteria The criteria of the PIR.
   * @param cursor The cursor of the PIR.
   * @param pirFilters The global filters of the PIR.
   * @returns The PIR.
   */
  const addPir = async (
    name: string,
    criteria: PirCriterionInput[],
    cursor: string,
    pirFilters: FilterGroup = buildFilters([]),
  ): Promise<ManagedPir> => {
    const stored = await pirAdd(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} ${name}`,
        pir_type: PirType.ThreatCustom,
        pir_rescan_days: 0,
        pir_filters: pirFilters,
        pir_criteria: criteria,
      },
    ) as BasicStoreEntityPir;
    storedPirs.push(stored);
    // The flag mutations and the resolved filters read the PIRs from the cache.
    resetCacheForEntity(ENTITY_TYPE_PIR);

    return {
      stored,
      pir: parsePir(stored),
      cursor,
      input: {
        name,
        criteria,
        pirFilters,
        startCursor: cursor,
      },
    };
  };

  /**
   * Give the flag of an entity in a PIR, the criteria named by their position in the PIR: the criteria of two PIRs
   * created from the same input have other ids but the same positions.
   *
   * @param managed The PIR.
   * @param entity The entity.
   * @returns The score and the sorted positions of the criteria explaining the flag.
   */
  const flagOf = async (managed: ManagedPir, entity: BasicStoreEntity) => {
    const information = await pirInformationOf(managed, entity);
    const positions = information.pir_explanation
      .map((explanation) => managed.pir.pir_criteria.findIndex((criterion) => criterion.id === explanation.criterion.id))
      .sort();

    return {
      score: information.pir_score,
      criteria: positions,
    };
  };

  /**
   * Assert that the rescan agrees with the live manager: a new PIR created from the same input, rescanned, flags the
   * entities as the live PIR does, with the same scores and criteria. The new PIR is deleted after.
   *
   * @param managed The live PIR.
   * @param entities The entities to compare, flagged or not.
   */
  const expectRescanAgrees = async (managed: ManagedPir, entities: BasicStoreEntity[]) => {
    rescanCount += 1;
    const rescanned = await addPir(
      `${managed.input.name} rescan ${rescanCount}`,
      managed.input.criteria,
      managed.input.startCursor,
      managed.input.pirFilters,
    );
    try {
      await runRescan(rescanned);
      for (const entity of entities) {
        expect({
          entity: entity.name,
          ...(await flagOf(rescanned, entity)),
        }).toEqual({
          entity: entity.name,
          ...(await flagOf(managed, entity)),
        });
      }
    } finally {
      await deletePir(testContext, ADMIN_USER, rescanned.stored.id);
      storedPirs.splice(storedPirs.indexOf(rescanned.stored), 1);
      resetCacheForEntity(ENTITY_TYPE_PIR);
    }
  };

  /**
   * Delete a relationship as the admin.
   *
   * @param relationship The relationship.
   */
  const deleteRelationship = async (relationship: BasicStoreRelation) => {
    await deleteElementById(testContext, ADMIN_USER, relationship.id, relationship.entity_type);
  };

  /**
   * Make a value of an open vocabulary available, as the platform drops the values it does not know. A vocabulary
   * created here is deleted after the tests, one already there is left alone.
   *
   * @param category The category of the vocabulary.
   * @param name The value.
   */
  const ensureVocabulary = async (category: VocabularyCategory, name: string) => {
    const existing = await internalLoadById(testContext, ADMIN_USER, idVocabulary(name, category));
    if (!existing) {
      const vocabulary = await addVocabulary(
        testContext,
        ADMIN_USER,
        {
          category,
          name,
        },
      );
      created.push([vocabulary.id, ENTITY_TYPE_VOCABULARY]);
    }
  };

  beforeAll(() => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
  });

  afterAll(async () => {
    try {
      for (const storedPir of storedPirs) {
        await deletePir(testContext, ADMIN_USER, storedPir.id);
      }
      resetCacheForEntity(ENTITY_TYPE_PIR);
      // Deleting the entities deletes their relationships, in reverse order: containers before their objects.
      for (const [id, type] of [...created].reverse()) {
        await deleteElementById(testContext, ADMIN_USER, id, type);
      }
    } finally {
      vi.restoreAllMocks();
    }
  });

  it('regards of, source: flags the threats targeting Microsoft Exchange Server, unflags them when the relationship is deleted', async () => {
    const cursor = await currentCursor();
    const exchange = await create(ENTITY_TYPE_IDENTITY_SYSTEM, { name: `${PREFIX} Microsoft Exchange Server` });
    const actor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} exchange actor` });
    const malware = await create(ENTITY_TYPE_MALWARE, { name: `${PREFIX} exchange malware` });
    const actorTargetsExchange = await relate(actor, 'targets', exchange);
    const malwareTargetsExchange = await relate(malware, 'targets', exchange);
    // An intrusion set cannot exploit: the validation accepts the criterion, the engine matches nothing for that pair.
    const managed = await addPir(
      'exchange',
      [buildCriterion(
        'target, exploit or use Exchange',
        [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE],
        [relationshipRule(
          PirRelationshipSide.From,
          buildFilters([
            ['entity_type', ['targets', 'exploits', 'uses']],
            ['toId', [exchange.id]],
          ]),
        )],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(flaggedDependencies(flagEntries, actor.id)).toEqual(new Set([actorTargetsExchange.id]));
    expect(flaggedDependencies(flagEntries, malware.id)).toEqual(new Set([malwareTargetsExchange.id]));
    await expectFlagged(managed, actor, [criterion.id]);
    await expectFlagged(managed, malware, [criterion.id]);
    await expectRescanAgrees(managed, [actor, malware]);

    await deleteRelationship(actorTargetsExchange);
    await deleteRelationship(malwareTargetsExchange);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([actor.id, malware.id]));
    await expectNotFlagged(managed, actor);
    await expectNotFlagged(managed, malware);
    await expectRescanAgrees(managed, [actor, malware]);
  });

  it('regards of, target: flags the vulnerability of a software of the technology list, unflags it when the relationship is deleted', async () => {
    const cursor = await currentCursor();
    const softwareA = await create(ENTITY_SOFTWARE, { name: `${PREFIX} technology list software A` });
    const softwareB = await create(ENTITY_SOFTWARE, { name: `${PREFIX} technology list software B` });
    const vulnerability = await create(ENTITY_TYPE_VULNERABILITY, { name: `${PREFIX} technology list vulnerability` });
    const softwareHasVulnerability = await relate(softwareB, 'has', vulnerability);
    const managed = await addPir(
      'technology list',
      [buildCriterion(
        'affects the technology list',
        [ENTITY_TYPE_VULNERABILITY],
        [relationshipRule(
          PirRelationshipSide.To,
          buildFilters([
            ['entity_type', ['has']],
            ['fromId', [softwareA.id, softwareB.id]],
          ]),
        )],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(flaggedDependencies(flagEntries, vulnerability.id)).toEqual(new Set([softwareHasVulnerability.id]));
    await expectFlagged(managed, vulnerability, [criterion.id]);
    await expectRescanAgrees(managed, [vulnerability]);

    await deleteRelationship(softwareHasVulnerability);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([vulnerability.id]));
    await expectNotFlagged(managed, vulnerability);
    await expectRescanAgrees(managed, [vulnerability]);
  });

  it('vocabulary attribute: flags the coinminer malware, unflags it when it becomes a ransomware', async () => {
    await ensureVocabulary(VocabularyCategory.MalwareTypeOv, 'coinminer');
    const cursor = await currentCursor();
    const malware = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} miners malware`,
      malware_types: ['coinminer'],
    });
    const other = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} miners other malware`,
      malware_types: ['worm'],
    });
    const managed = await addPir(
      'miners',
      [buildCriterion(
        'miners',
        [ENTITY_TYPE_MALWARE],
        [entityRule(buildFilters(
          [
            ['malware_types', ['coinminer']],
            ['malware_types', ['miner']],
            ['malware_types', ['cryptominer']],
          ],
          FilterMode.Or,
        ))],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([malware.id]));
    expect(flaggedDependencies(flagEntries, malware.id)).toEqual(new Set([malware.id]));
    await expectFlagged(managed, malware, [criterion.id]);
    await expectNotFlagged(managed, other);
    await expectRescanAgrees(managed, [malware, other]);

    await updateAttribute(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE, [{
      key: 'malware_types',
      value: ['ransomware'],
    }]);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([malware.id]));
    await expectNotFlagged(managed, malware);
    await expectRescanAgrees(managed, [malware, other]);
  });

  it('labels: flags the entity labelled ai, unflags it when the label is removed', async () => {
    const cursor = await currentCursor();
    // A label of this file only: the label "ai" may be shared test data.
    const label = await addLabel(testContext, ADMIN_USER, { value: `${PREFIX}-ai` });
    created.push([label.id, ENTITY_TYPE_LABEL]);
    const entity = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} label ai malware`,
      objectLabel: [label.id],
    });
    const managed = await addPir(
      'label ai',
      [buildCriterion(
        'labelled ai',
        [ABSTRACT_STIX_DOMAIN_OBJECT],
        [entityRule(buildFilters([['objectLabel', [label.id]]]))],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([entity.id]));
    await expectFlagged(managed, entity, [criterion.id]);
    await expectRescanAgrees(managed, [entity]);

    await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, entity.id, label.id, RELATION_OBJECT_LABEL);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([entity.id]));
    await expectNotFlagged(managed, entity);
    await expectRescanAgrees(managed, [entity]);
  });

  it('keywords: flags the entity mentioning AI and the report about quantum computing, unflags them when their text changes', async () => {
    const cursor = await currentCursor();
    const entity = await create(ENTITY_TYPE_INTRUSION_SET, {
      name: `${PREFIX} keywords actor`,
      description: 'This actor writes its lures with AI tools.',
    });
    const emailEntity = await create(ENTITY_TYPE_INTRUSION_SET, {
      name: `${PREFIX} keywords email actor`,
      description: 'This actor sends email.',
    });
    const report = await create(ENTITY_TYPE_CONTAINER_REPORT, {
      name: `${PREFIX} keywords report`,
      published: '2026-12-03T00:00:00.000Z',
      content: '<p>The threat of quantum computing to current cryptography.</p>',
    });
    const managed = await addPir(
      'keywords',
      [buildCriterion(
        'AI or quantum computing',
        [ABSTRACT_STIX_DOMAIN_OBJECT, ENTITY_TYPE_CONTAINER_REPORT],
        [
          entityRule(buildFilters([['description', ['AI'], FilterOperator.Search]])),
          entityRule(buildFilters([['content', ['quantum computing'], FilterOperator.Search]])),
        ],
        FilterMode.Or,
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([entity.id, report.id]));
    await expectFlagged(managed, entity, [criterion.id]);
    await expectFlagged(managed, report, [criterion.id]);
    await expectNotFlagged(managed, emailEntity);
    await expectRescanAgrees(managed, [entity, report, emailEntity]);

    await updateAttribute(testContext, ADMIN_USER, entity.id, ENTITY_TYPE_INTRUSION_SET, [{
      key: 'description',
      value: ['This actor writes its lures by hand.'],
    }]);
    await updateAttribute(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT, [{
      key: 'content',
      value: ['<p>The threat of ransomware to hospitals.</p>'],
    }]);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([entity.id, report.id]));
    await expectNotFlagged(managed, entity);
    await expectNotFlagged(managed, report);
    await expectRescanAgrees(managed, [entity, report, emailEntity]);
  });

  it('specific entities: flags the listed actor only, never an unlisted one', async () => {
    const cursor = await currentCursor();
    const listedActor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} priority actors listed actor` });
    const listedGroup = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `${PREFIX} priority actors listed group` });
    const unlistedActor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} priority actors unlisted actor` });
    const managed = await addPir(
      'priority actors',
      [buildCriterion(
        'priority actors',
        [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR],
        [entityRule(buildFilters([['ids', [listedActor.id, listedGroup.id]]]))],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([listedActor.id, listedGroup.id]));
    await expectFlagged(managed, listedActor, [criterion.id]);
    await expectFlagged(managed, listedGroup, [criterion.id]);
    await expectNotFlagged(managed, unlistedActor);
    await expectRescanAgrees(managed, [listedActor, listedGroup, unlistedActor]);

    // An update of the unlisted actor still flags nothing: its "no flag" is sent, and the apply writes nothing.
    await updateAttribute(testContext, ADMIN_USER, unlistedActor.id, ENTITY_TYPE_INTRUSION_SET, [{
      key: 'description',
      value: [`${PREFIX} updated`],
    }]);
    expect(await runManager(managed)).toEqual([{
      sourceId: unlistedActor.id,
      explanations: [],
      unflagCriterionIds: [criterion.id],
    }]);
    await expectNotFlagged(managed, unlistedActor);
  });

  it('AND across an attribute and a relationship: flags the RAT targeting financial services, unflags it when the targets is deleted', async () => {
    const cursor = await currentCursor();
    const financial = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} rat financial services` });
    const rat = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} rat rat`,
      malware_types: ['remote-access-trojan'],
    });
    const worm = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} rat worm`,
      malware_types: ['worm'],
    });
    const ratTargetsFinancial = await relate(rat, 'targets', financial);
    await relate(worm, 'targets', financial);
    const managed = await addPir(
      'rat',
      [buildCriterion(
        'trojan targeting financial services',
        [ENTITY_TYPE_MALWARE],
        [
          entityRule(buildFilters([['malware_types', ['trojan', 'remote-access-trojan']]])),
          relationshipRule(
            PirRelationshipSide.From,
            buildFilters([
              ['entity_type', ['targets']],
              ['toId', [financial.id]],
            ]),
          ),
        ],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([rat.id]));
    expect(flaggedDependencies(flagEntries, rat.id)).toEqual(new Set([rat.id, ratTargetsFinancial.id]));
    await expectFlagged(managed, rat, [criterion.id]);
    await expectNotFlagged(managed, worm);
    await expectRescanAgrees(managed, [rat, worm]);

    await deleteRelationship(ratTargetsFinancial);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([rat.id]));
    await expectNotFlagged(managed, rat);
    await expectRescanAgrees(managed, [rat, worm]);
  });

  it('two relationships: flags the actor only once it targets both VMware ESXi and healthcare, unflags it when one is deleted', async () => {
    const cursor = await currentCursor();
    const esxi = await create(ENTITY_TYPE_IDENTITY_SYSTEM, { name: `${PREFIX} esxi and healthcare VMware ESXi` });
    const healthcare = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} esxi and healthcare healthcare` });
    const actor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} esxi and healthcare actor` });
    const actorTargetsEsxi = await relate(actor, 'targets', esxi);
    const managed = await addPir(
      'esxi and healthcare',
      [buildCriterion(
        'ESXi and healthcare',
        [ENTITY_TYPE_INTRUSION_SET],
        [
          relationshipRule(
            PirRelationshipSide.From,
            buildFilters([
              ['entity_type', ['targets']],
              ['toId', [esxi.id]],
            ]),
          ),
          relationshipRule(
            PirRelationshipSide.From,
            buildFilters([
              ['entity_type', ['targets']],
              ['toId', [healthcare.id]],
            ]),
          ),
        ],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    // Only one of the two relationships: not flagged. Its "no flag" is sent, and the apply writes nothing.
    expect(await runManager(managed)).toEqual([{
      sourceId: actor.id,
      explanations: [],
      unflagCriterionIds: [criterion.id],
    }]);
    await expectNotFlagged(managed, actor);
    await expectRescanAgrees(managed, [actor]);

    const actorTargetsHealthcare = await relate(actor, 'targets', healthcare);
    const flagEntries = await runManager(managed);
    expect(flaggedDependencies(flagEntries, actor.id)).toEqual(new Set([actorTargetsEsxi.id, actorTargetsHealthcare.id]));
    await expectFlagged(managed, actor, [criterion.id]);
    await expectRescanAgrees(managed, [actor]);

    await deleteRelationship(actorTargetsEsxi);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([actor.id]));
    await expectNotFlagged(managed, actor);
    await expectRescanAgrees(managed, [actor]);
  });

  it('OR within a rule: flags the ransomware and the malware using T1490, unflags each when it stops matching', async () => {
    const cursor = await currentCursor();
    const t1486 = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `${PREFIX} ransomware behaviour T1486 Data Encrypted for Impact` });
    const t1490 = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `${PREFIX} ransomware behaviour T1490 Inhibit System Recovery` });
    const t1489 = await create(ENTITY_TYPE_ATTACK_PATTERN, { name: `${PREFIX} ransomware behaviour T1489 Service Stop` });
    const ransomware = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} ransomware behaviour ransomware`,
      malware_types: ['ransomware'],
    });
    const wiper = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} ransomware behaviour wiper`,
      malware_types: ['wiper'],
    });
    const wiperUsesT1490 = await relate(wiper, 'uses', t1490);
    const managed = await addPir(
      'ransomware behaviour',
      [buildCriterion(
        'ransomware behaviour',
        [ENTITY_TYPE_MALWARE],
        [entityRule(buildFilters(
          [
            ['malware_types', ['ransomware']],
            regardingOf('uses', [t1486.id, t1490.id, t1489.id]),
          ],
          FilterMode.Or,
        ))],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([ransomware.id, wiper.id]));
    await expectFlagged(managed, ransomware, [criterion.id]);
    await expectFlagged(managed, wiper, [criterion.id]);
    await expectRescanAgrees(managed, [ransomware, wiper]);

    await deleteRelationship(wiperUsesT1490);
    await updateAttribute(testContext, ADMIN_USER, ransomware.id, ENTITY_TYPE_MALWARE, [{
      key: 'malware_types',
      value: ['worm'],
    }]);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([ransomware.id, wiper.id]));
    await expectNotFlagged(managed, ransomware);
    await expectNotFlagged(managed, wiper);
    await expectRescanAgrees(managed, [ransomware, wiper]);
  });

  it('group of rules: flags the ransomware family targeting financial services, unflags it when the targets is deleted', async () => {
    const cursor = await currentCursor();
    const financial = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} group financial services` });
    const ransomware = await create(ENTITY_TYPE_MALWARE, {
      name: `${PREFIX} group ransomware`,
      malware_types: ['ransomware'],
    });
    const ransomwareTargetsFinancial = await relate(ransomware, 'targets', financial);
    const managed = await addPir(
      'group of rules',
      [buildCriterion(
        'group ransomware targeting financial services',
        [ENTITY_TYPE_MALWARE],
        [
          entityRule(buildFilters([['malware_types', ['ransomware']]])),
          relationshipRule(
            PirRelationshipSide.From,
            buildFilters([
              ['entity_type', ['targets']],
              ['toId', [financial.id]],
            ]),
          ),
        ],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(flaggedDependencies(flagEntries, ransomware.id)).toEqual(new Set([ransomware.id, ransomwareTargetsFinancial.id]));
    await expectFlagged(managed, ransomware, [criterion.id]);
    await expectRescanAgrees(managed, [ransomware]);

    await deleteRelationship(ransomwareTargetsFinancial);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([ransomware.id]));
    await expectNotFlagged(managed, ransomware);
    await expectRescanAgrees(managed, [ransomware]);
  });

  it('other end\'s attributes: flags the campaign attributed to a financially motivated actor, unflags it when the motivation changes', async () => {
    await ensureVocabulary(VocabularyCategory.AttackMotivationOv, 'financial-gain');
    const cursor = await currentCursor();
    const actor = await create(ENTITY_TYPE_INTRUSION_SET, {
      name: `${PREFIX} financial motivation actor`,
      primary_motivation: 'financial-gain',
    });
    const campaign = await create(ENTITY_TYPE_CAMPAIGN, { name: `${PREFIX} financial motivation campaign` });
    const campaignAttributedToActor = await relate(campaign, 'attributed-to', actor);
    const managed = await addPir(
      'financial motivation',
      [buildCriterion(
        'attributed to a financially motivated actor',
        [ENTITY_TYPE_CAMPAIGN],
        [relationshipRule(
          PirRelationshipSide.From,
          buildFilters([
            ['entity_type', ['attributed-to']],
            ['dynamicTo', [buildFilters([['primary_motivation', ['financial-gain']]])]],
          ]),
        )],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(flaggedDependencies(flagEntries, campaign.id)).toEqual(new Set([campaignAttributedToActor.id]));
    await expectFlagged(managed, campaign, [criterion.id]);
    await expectRescanAgrees(managed, [campaign]);

    await updateAttribute(testContext, ADMIN_USER, actor.id, ENTITY_TYPE_INTRUSION_SET, [{
      key: 'primary_motivation',
      value: ['ideology'],
    }]);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([campaign.id]));
    await expectNotFlagged(managed, campaign);
    await expectRescanAgrees(managed, [campaign]);
  });

  describe('confidence and inferred relationships', () => {
    let financial: BasicStoreEntity;
    let france: BasicStoreEntity;
    let spain: BasicStoreEntity;
    let confidentActor: BasicStoreEntity;
    let unconfidentActor: BasicStoreEntity;
    let inferredActor: BasicStoreEntity;
    let confidentTargets: BasicStoreRelation;
    let inferredTargets: BasicStoreRelation;
    let withInferred: ManagedPir;
    let withoutInferred: ManagedPir;

    /**
     * Build the criterion of the confidence scenario: actors targeting the financial sector, France or Spain.
     *
     * @param name The name of the criterion.
     * @param excludeInferred True to exclude the inferred relationships in the rule.
     * @returns The criterion input.
     */
    const targetsCriterion = (name: string, excludeInferred: boolean) => buildCriterion(
      name,
      [ENTITY_TYPE_INTRUSION_SET],
      [relationshipRule(
        PirRelationshipSide.From,
        buildFilters([
          ['entity_type', ['targets']],
          ['toId', [financial.id, france.id, spain.id]],
          ...(excludeInferred
            ? [[IS_INFERRED_FILTER, ['false']] as FilterSpec]
            : []),
        ]),
      )],
    );

    beforeAll(async () => {
      const cursor = await currentCursor();
      financial = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} confidence financial` });
      france = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `${PREFIX} confidence France` });
      spain = await create(ENTITY_TYPE_LOCATION_COUNTRY, { name: `${PREFIX} confidence Spain` });
      confidentActor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} confidence confident actor` });
      unconfidentActor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} confidence unconfident actor` });
      inferredActor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} confidence inferred actor` });
      confidentTargets = await relate(confidentActor, 'targets', france, { confidence: 80 });
      await relate(unconfidentActor, 'targets', spain, { confidence: 30 });
      // An inferred relationship, stored as the rule engine does.
      const inference = await createInferredRelation(
        testContext,
        {
          fromId: inferredActor.id,
          toId: financial.id,
          relationship_type: 'targets',
        },
        createRuleContent(INFERENCE_RULE_ID, [inferredActor.id, financial.id], [inferredActor.id, financial.id], {}),
      );
      inferredTargets = inference?.element as BasicStoreRelation;
      expect(inferredTargets.confidence).toBeGreaterThanOrEqual(50);

      const pirFilters = buildFilters([['confidence', ['50'], FilterOperator.Gte]]);
      withInferred = await addPir(
        'confidence with inferred',
        [targetsCriterion('confidence with inferred', false)],
        cursor,
        pirFilters,
      );
      withoutInferred = await addPir(
        'confidence without inferred',
        [targetsCriterion('confidence without inferred', true)],
        cursor,
        pirFilters,
      );
    });

    it('a confident relationship flags, a confidence-30 one does not, an inferred one flags only when the rule does not exclude inferred', async () => {
      const withInferredEntries = await runManager(withInferred);
      expect(sourcesOf(withInferredEntries, 'flag')).toEqual(new Set([confidentActor.id, inferredActor.id]));
      expect(flaggedDependencies(withInferredEntries, inferredActor.id)).toEqual(new Set([inferredTargets.id]));
      await expectFlagged(withInferred, confidentActor, [withInferred.pir.pir_criteria[0].id]);
      await expectFlagged(withInferred, inferredActor, [withInferred.pir.pir_criteria[0].id]);
      await expectNotFlagged(withInferred, unconfidentActor);

      const withoutInferredEntries = await runManager(withoutInferred);
      expect(sourcesOf(withoutInferredEntries, 'flag')).toEqual(new Set([confidentActor.id]));
      await expectFlagged(withoutInferred, confidentActor, [withoutInferred.pir.pir_criteria[0].id]);
      await expectNotFlagged(withoutInferred, inferredActor);
      await expectNotFlagged(withoutInferred, unconfidentActor);
      await expectRescanAgrees(withInferred, [confidentActor, unconfidentActor, inferredActor]);
      await expectRescanAgrees(withoutInferred, [confidentActor, unconfidentActor, inferredActor]);
    });

    it('lowering the confidence below 50 unflags the actor', async () => {
      await updateAttribute(testContext, ADMIN_USER, confidentTargets.id, 'targets', [{
        key: 'confidence',
        value: [30],
      }]);

      const withInferredEntries = await runManager(withInferred);
      expect(sourcesOf(withInferredEntries, 'unflag')).toEqual(new Set([confidentActor.id]));
      await expectNotFlagged(withInferred, confidentActor);
      await expectFlagged(withInferred, inferredActor, [withInferred.pir.pir_criteria[0].id]);

      const withoutInferredEntries = await runManager(withoutInferred);
      expect(sourcesOf(withoutInferredEntries, 'unflag')).toEqual(new Set([confidentActor.id]));
      await expectNotFlagged(withoutInferred, confidentActor);
      await expectRescanAgrees(withInferred, [confidentActor, unconfidentActor, inferredActor]);
      await expectRescanAgrees(withoutInferred, [confidentActor, unconfidentActor, inferredActor]);
    });
  });

  it('container rule: flags the actor in a report published by the trusted source, unflags it when removed from the report', async () => {
    const cursor = await currentCursor();
    const trustedSource = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `${PREFIX} container trusted source` });
    const otherSource = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `${PREFIX} container other source` });
    const actor = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `${PREFIX} container actor` });
    const otherActor = await create(ENTITY_TYPE_INTRUSION_SET, { name: `${PREFIX} container other actor` });
    const trustedReport = await create(ENTITY_TYPE_CONTAINER_REPORT, {
      name: `${PREFIX} container trusted report`,
      published: '2026-12-03T00:00:00.000Z',
      createdBy: trustedSource.id,
      objects: [actor.id],
    });
    await create(ENTITY_TYPE_CONTAINER_REPORT, {
      name: `${PREFIX} container other report`,
      published: '2026-12-03T00:00:00.000Z',
      createdBy: otherSource.id,
      objects: [otherActor.id],
    });
    const managed = await addPir(
      'container',
      [buildCriterion(
        'container published by the trusted source',
        [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR],
        [{
          kind: PirRuleKind.Container,
          filters: buildFilters([['createdBy', [trustedSource.id]]]),
        }],
      )],
      cursor,
    );
    const [criterion] = managed.pir.pir_criteria;

    const flagEntries = await runManager(managed);
    expect(sourcesOf(flagEntries, 'flag')).toEqual(new Set([actor.id]));
    expect(flaggedDependencies(flagEntries, actor.id)).toEqual(new Set([trustedReport.id]));
    await expectFlagged(managed, actor, [criterion.id]);
    await expectNotFlagged(managed, otherActor);
    await expectRescanAgrees(managed, [actor, otherActor]);

    await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, trustedReport.id, actor.id, RELATION_OBJECT);
    const unflagEntries = await runManager(managed);
    expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([actor.id]));
    await expectNotFlagged(managed, actor);
    await expectRescanAgrees(managed, [actor, otherActor]);
  });

  describe('container rule: the report of the trusted source changes', () => {
    /**
     * Flag an actor through a report published by a trusted source, under a container rule on that source. The report
     * is not left to the cleanup: a test may delete it.
     *
     * @param name The name of the scenario.
     * @returns The PIR, the actor, the report and another source.
     */
    const flagThroughTrustedReport = async (name: string) => {
      const cursor = await currentCursor();
      const trustedSource = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `${PREFIX} ${name} trusted source` });
      const otherSource = await create(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name: `${PREFIX} ${name} other source` });
      const actor = await create(ENTITY_TYPE_THREAT_ACTOR_GROUP, { name: `${PREFIX} ${name} actor` });
      const report = await createEntity(
        testContext,
        ADMIN_USER,
        {
          name: `${PREFIX} ${name} trusted report`,
          published: '2026-12-03T00:00:00.000Z',
          createdBy: trustedSource.id,
          objects: [actor.id],
        },
        ENTITY_TYPE_CONTAINER_REPORT,
      ) as BasicStoreEntity;
      const managed = await addPir(
        name,
        [buildCriterion(
          `${name} published by the trusted source`,
          [ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_THREAT_ACTOR],
          [{
            kind: PirRuleKind.Container,
            filters: buildFilters([['createdBy', [trustedSource.id]]]),
          }],
        )],
        cursor,
      );

      const flagEntries = await runManager(managed);
      expect(flaggedDependencies(flagEntries, actor.id)).toEqual(new Set([report.id]));
      await expectFlagged(managed, actor, [managed.pir.pir_criteria[0].id]);
      await expectRescanAgrees(managed, [actor]);

      return {
        managed,
        actor,
        report,
        otherSource,
      };
    };

    it('deleting the report unflags its actor', async () => {
      const {
        managed,
        actor,
        report,
      } = await flagThroughTrustedReport('deleted report');

      await deleteElementById(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
      const unflagEntries = await runManager(managed);

      expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([actor.id]));
      await expectNotFlagged(managed, actor);
      await expectRescanAgrees(managed, [actor]);
    });

    it('moving the author of the report away from the trusted source unflags its actor', async () => {
      const {
        managed,
        actor,
        report,
        otherSource,
      } = await flagThroughTrustedReport('author changed');
      try {
        await updateAttribute(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT, [{
          key: 'createdBy',
          value: [otherSource.id],
        }]);
        const unflagEntries = await runManager(managed);

        expect(sourcesOf(unflagEntries, 'unflag')).toEqual(new Set([actor.id]));
        await expectNotFlagged(managed, actor);
        await expectRescanAgrees(managed, [actor]);
      } finally {
        await deleteElementById(testContext, ADMIN_USER, report.id, ENTITY_TYPE_CONTAINER_REPORT);
      }
    });
  });

  describe('scoring', () => {
    it('an entity matching one, two, then one of three criteria scores 33, 67, 33', async () => {
      const cursor = await currentCursor();
      const label = await addLabel(testContext, ADMIN_USER, { value: `${PREFIX}-scoring` });
      created.push([label.id, ENTITY_TYPE_LABEL]);
      const sector = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} scoring sector` });
      const malware = await create(ENTITY_TYPE_MALWARE, {
        name: `${PREFIX} scoring malware`,
        malware_types: ['backdoor'],
      });
      const managed = await addPir(
        'scoring',
        [
          buildCriterion(
            'scoring backdoor',
            [ENTITY_TYPE_MALWARE],
            [entityRule(buildFilters([['malware_types', ['backdoor']]]))],
          ),
          buildCriterion(
            'scoring labelled',
            [ENTITY_TYPE_MALWARE],
            [entityRule(buildFilters([['objectLabel', [label.id]]]))],
          ),
          buildCriterion(
            'scoring targets the sector',
            [ENTITY_TYPE_MALWARE],
            [relationshipRule(
              PirRelationshipSide.From,
              buildFilters([
                ['entity_type', ['targets']],
                ['toId', [sector.id]],
              ]),
            )],
          ),
        ],
        cursor,
      );
      const [backdoorCriterion, labelledCriterion] = managed.pir.pir_criteria;

      await runManager(managed);
      await expectFlagged(managed, malware, [backdoorCriterion.id], 33);
      await expectRescanAgrees(managed, [malware]);

      await stixDomainObjectAddRelation(testContext, ADMIN_USER, malware.id, {
        toId: label.id,
        relationship_type: RELATION_OBJECT_LABEL,
      });
      await runManager(managed);
      await expectFlagged(managed, malware, [backdoorCriterion.id, labelledCriterion.id], 67);
      await expectRescanAgrees(managed, [malware]);

      await stixDomainObjectDeleteRelation(testContext, ADMIN_USER, malware.id, label.id, RELATION_OBJECT_LABEL);
      await runManager(managed);
      await expectFlagged(managed, malware, [backdoorCriterion.id], 33);
      await expectRescanAgrees(managed, [malware]);
    });

    it('an attribute update keeps the flag of a relationship criterion it does not re-check, and the score', async () => {
      const cursor = await currentCursor();
      const sector = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} partial scoring sector` });
      const malware = await create(ENTITY_TYPE_MALWARE, {
        name: `${PREFIX} partial scoring malware`,
        malware_types: ['backdoor'],
      });
      await relate(malware, 'targets', sector);
      const managed = await addPir(
        'partial scoring',
        [
          buildCriterion(
            'partial scoring backdoor',
            [ENTITY_TYPE_MALWARE],
            [entityRule(buildFilters([['malware_types', ['backdoor']]]))],
          ),
          buildCriterion(
            'partial scoring targets the sector',
            [ENTITY_TYPE_MALWARE],
            [relationshipRule(
              PirRelationshipSide.From,
              buildFilters([
                ['entity_type', ['targets']],
                ['toId', [sector.id]],
              ]),
            )],
          ),
        ],
        cursor,
      );
      const [backdoorCriterion, targetsCriterion] = managed.pir.pir_criteria;

      await runManager(managed);
      await expectFlagged(managed, malware, [backdoorCriterion.id, targetsCriterion.id], 100);
      await expectRescanAgrees(managed, [malware]);

      // The update re-checks the backdoor criterion only, which still matches with the same explanation: it is sent
      // again, and the apply writes nothing.
      await updateAttribute(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE, [{
        key: 'description',
        value: [`${PREFIX} partial scoring updated`],
      }]);
      expect(await runManager(managed)).toEqual([{
        sourceId: malware.id,
        explanations: [{
          criterion_id: backdoorCriterion.id,
          dependencies: [{
            element_id: malware.id,
            author_id: null,
          }],
        }],
        unflagCriterionIds: [],
      }]);
      await expectFlagged(managed, malware, [backdoorCriterion.id, targetsCriterion.id], 100);
    });
  });

  describe('live stream and rescan at the same time', () => {
    /**
     * Build the criterion of the scenarios: malware targeting one of two sectors.
     *
     * @param name The name of the criterion.
     * @param sectors The sectors.
     * @returns The criterion input.
     */
    const targetsSectorsCriterion = (name: string, sectors: BasicStoreEntity[]) => buildCriterion(
      name,
      [ENTITY_TYPE_MALWARE],
      [relationshipRule(
        PirRelationshipSide.From,
        buildFilters([
          ['entity_type', ['targets']],
          ['toId', sectors.map((sector) => sector.id)],
        ]),
      )],
    );

    it('a relationship deleted while the rescan runs: the flag the rescan read before is dropped', async () => {
      const cursor = await currentCursor();
      const financial = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} concurrent delete financial` });
      const banking = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} concurrent delete banking` });
      const malware = await create(ENTITY_TYPE_MALWARE, { name: `${PREFIX} concurrent delete malware` });
      const malwareTargetsFinancial = await relate(malware, 'targets', financial);
      const managed = await addPir(
        'concurrent delete',
        [targetsSectorsCriterion('concurrent delete targets a sector', [financial, banking])],
        cursor,
      );

      // The rescan read the relationship: before its flag is applied, the relationship is deleted and the live
      // manager reads the deletion.
      let raced = false;
      const published = await runRescan(managed, async (inputs) => {
        if (!raced && inputs.some((input) => input.sourceId === malware.id)) {
          raced = true;
          await deleteRelationship(malwareTargetsFinancial);
          await runManager(managed);
        }
      });

      expect(raced).toBe(true);
      expect(sourcesOf(published, 'flag').has(malware.id)).toBe(true);
      await expectNotFlagged(managed, malware);
    });

    it('a relationship created while the rescan runs: the unflag the rescan read before keeps the new flag', async () => {
      const cursor = await currentCursor();
      const financial = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} concurrent create financial` });
      const banking = await create(ENTITY_TYPE_IDENTITY_SECTOR, { name: `${PREFIX} concurrent create banking` });
      const malware = await create(ENTITY_TYPE_MALWARE, { name: `${PREFIX} concurrent create malware` });
      const malwareTargetsFinancial = await relate(malware, 'targets', financial);
      const managed = await addPir(
        'concurrent create',
        [targetsSectorsCriterion('concurrent create targets a sector', [financial, banking])],
        cursor,
      );
      const [criterion] = managed.pir.pir_criteria;
      await runManager(managed);
      await expectFlagged(managed, malware, [criterion.id]);

      // The relationship is deleted, and the rescan reads it: no longer matching. Before its unflag is applied, a
      // relationship to the other sector is created and the live manager flags the malware again with it.
      await deleteRelationship(malwareTargetsFinancial);
      let malwareTargetsBanking: BasicStoreRelation | undefined;
      const published = await runRescan(managed, async (inputs) => {
        if (!malwareTargetsBanking && inputs.some((input) => input.sourceId === malware.id)) {
          malwareTargetsBanking = await relate(malware, 'targets', banking);
          await runManager(managed);
        }
      });

      expect(malwareTargetsBanking).toBeDefined();
      expect(sourcesOf(published, 'unflag').has(malware.id)).toBe(true);
      await expectFlagged(managed, malware, [criterion.id]);
      const [inPir] = await fullRelationsList<BasicStoreRelationPir>(testContext, ADMIN_USER, RELATION_IN_PIR, {
        fromId: malware.id,
        toId: managed.pir.id,
      });
      expect(inPir.pir_explanation.flatMap((explanation) => explanation.dependencies.map((dependency) => dependency.element_id)))
        .toEqual([(malwareTargetsBanking as BasicStoreRelation).id]);
    });
  });

  describe('decisions not applied yet', () => {
    /**
     * Evaluate a batch of events for a PIR with the engine, with fresh metrics, without applying anything.
     *
     * @param managed The PIR.
     * @param events The events of the batch.
     * @returns The decisions and the metrics of the batch.
     */
    const decide = async (managed: ManagedPir, events: SseEvent<DataEvent>[]) => {
      const metrics = newPirEngineMetrics(managed.pir.id);
      const decisions = await evaluatePirBatch(
        testContext,
        managed.pir,
        buildPirRuleProfiles(managed.pir, await loadPirTesterKeys(testContext)),
        events,
        metrics,
      );

      return {
        decisions,
        metrics,
      };
    };

    /**
     * Apply the decisions of a batch as the worker does, through the batch mutation.
     *
     * @param managed The PIR.
     * @param decisions The decisions of a batch.
     */
    const apply = async (managed: ManagedPir, decisions: PirDecision[]) => {
      await pirApplyDecisions(
        testContext,
        PIR_MANAGER_USER,
        managed.pir.id,
        toPirDecisionInputs(decisions),
      );
    };

    /**
     * List the in-pir relationships of a source in a PIR.
     *
     * @param managed The PIR.
     * @param source The source.
     * @returns The in-pir relationships.
     */
    const inPirsOf = (managed: ManagedPir, source: BasicStoreEntity) => fullRelationsList<BasicStoreRelationPir>(
      testContext,
      ADMIN_USER,
      RELATION_IN_PIR,
      {
        fromId: source.id,
        toId: managed.pir.id,
      },
    );

    /**
     * Read what a write of a flag would move: the update date of the in-pir relationship of a source and the score
     * date of the source for the PIR.
     *
     * @param managed The PIR.
     * @param source The source.
     * @returns The relationship update date and the last score date of the source.
     */
    const flagDatesOf = async (managed: ManagedPir, source: BasicStoreEntity) => {
      const [inPir] = await inPirsOf(managed, source);
      const loaded = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, source.id);

      return {
        relationshipUpdatedAt: inPir?.updated_at,
        lastScoreDate: loaded.pir_information?.find((information) => information.pir_id === managed.pir.id)?.last_pir_score_date,
      };
    };

    /**
     * Create a rootkit and a PIR flagging the rootkits, its cursor set before the rootkit.
     *
     * @param name The name of the fixtures.
     * @returns The rootkit, the PIR, its criterion and the cursor read before the rootkit.
     */
    const rootkitFixture = async (name: string) => {
      const cursor = await currentCursor();
      const malware = await create(ENTITY_TYPE_MALWARE, {
        name: `${PREFIX} ${name} malware`,
        malware_types: ['rootkit'],
      });
      const managed = await addPir(
        name,
        [buildCriterion(
          `${name} rootkit`,
          [ENTITY_TYPE_MALWARE],
          [entityRule(buildFilters([['malware_types', ['rootkit']]]))],
        )],
        cursor,
      );
      const [criterion] = managed.pir.pir_criteria;

      return {
        cursor,
        malware,
        managed,
        criterion,
      };
    };

    /**
     * Change the malware types of a malware.
     *
     * @param malware The malware.
     * @param malwareTypes The new malware types.
     */
    const setMalwareTypes = async (malware: BasicStoreEntity, malwareTypes: string[]) => {
      await updateAttribute(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE, [{
        key: 'malware_types',
        value: malwareTypes,
      }]);
    };

    it('sends an unflag for a flag still in the queue when the entity no longer matches', async () => {
      const {
        cursor,
        malware,
        managed,
        criterion,
      } = await rootkitFixture('queued flag');

      // Batch N: the malware matches, the flag is not applied yet.
      const { decisions: firstDecisions } = await decide(managed, await readEventsSince(cursor));
      expect(firstDecisions.map(({ sourceId }) => sourceId)).toEqual([malware.id]);
      expect(firstDecisions[0].flag.map((explanation) => explanation.criterion.id)).toEqual([criterion.id]);

      // Batch N+1: the malware no longer matches. Elasticsearch has no flag yet, the unflag is sent anyway.
      const secondCursor = await currentCursor();
      await setMalwareTypes(malware, ['backdoor']);
      const { decisions: secondDecisions } = await decide(managed, await readEventsSince(secondCursor));
      expect(secondDecisions).toEqual([{
        sourceId: malware.id,
        flag: [],
        unflagCriterionIds: [criterion.id],
      }]);

      await apply(managed, firstDecisions);
      await apply(managed, secondDecisions);
      expect(await inPirsOf(managed, malware)).toEqual([]);
      await expectNotFlagged(managed, malware);
    });

    it('sends the flag again when an unflag is still in the queue and the entity matches again', async () => {
      const {
        cursor,
        malware,
        managed,
        criterion,
      } = await rootkitFixture('queued unflag');
      const { decisions: flagDecisions } = await decide(managed, await readEventsSince(cursor));
      await apply(managed, flagDecisions);
      await expectFlagged(managed, malware, [criterion.id]);

      // Batch N: the malware no longer matches, the unflag is not applied yet.
      const firstCursor = await currentCursor();
      await setMalwareTypes(malware, ['backdoor']);
      const { decisions: firstDecisions } = await decide(managed, await readEventsSince(firstCursor));
      expect(firstDecisions).toEqual([{
        sourceId: malware.id,
        flag: [],
        unflagCriterionIds: [criterion.id],
      }]);

      // Batch N+1: the malware matches again. Elasticsearch still holds the same explanation, the flag is sent anyway.
      const secondCursor = await currentCursor();
      await setMalwareTypes(malware, ['rootkit']);
      const { decisions: secondDecisions } = await decide(managed, await readEventsSince(secondCursor));
      expect(secondDecisions).toEqual([{
        sourceId: malware.id,
        flag: flagDecisions[0].flag,
        unflagCriterionIds: [],
      }]);

      await apply(managed, firstDecisions);
      await apply(managed, secondDecisions);
      await expectFlagged(managed, malware, [criterion.id]);
    });

    it('sends the flag of a pair whose explanation is unchanged, and the apply writes nothing', async () => {
      const {
        cursor,
        malware,
        managed,
      } = await rootkitFixture('unchanged');
      const events = await readEventsSince(cursor);
      const { decisions: flagDecisions } = await decide(managed, events);
      await apply(managed, flagDecisions);
      const before = await flagDatesOf(managed, malware);
      expect(before.relationshipUpdatedAt).toBeDefined();
      expect(before.lastScoreDate).toBeDefined();

      // The same events again: the explanation equals the stored one, it is sent anyway.
      const {
        decisions,
        metrics,
      } = await decide(managed, events);
      expect(decisions).toEqual(flagDecisions);
      expect(metrics.flags).toBe(1);

      await apply(managed, decisions);
      expect(await flagDatesOf(managed, malware)).toEqual(before);
    });
  });
});
