import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FilterGroup } from '../../../../../src/generated/graphql';
import * as cache from '../../../../../src/database/cache';
import * as middlewareLoader from '../../../../../src/database/middleware-loader';
import { getFullFilterKeyTestersMap } from '../../../../../src/utils/filtering/filtering-stix/stix-testers';
import { SYSTEM_USER } from '../../../../../src/utils/access';
import { testContext } from '../../../../utils/testQuery';
import { evaluateRule } from '../../../../../src/modules/pir/engine/pir-engine-evaluate';
import { newPirEngineMetrics } from '../../../../../src/modules/pir/engine/pir-engine-metrics';
import { buildRuleProfile } from '../../../../../src/modules/pir/engine/pir-engine-rules';
import type { BatchElement } from '../../../../../src/modules/pir/engine/pir-engine-types';
import type { ParsedPirRule } from '../../../../../src/modules/pir/pir-types';
import { buildAndFilterGroup, buildCriterion, buildEntityStix, buildFilterGroup, buildPir, buildRule, INTRUSION_SET, MALWARE } from './pir-engine-fixtures';

// The custom field testers are read from the cache, not available in unit tests: no custom field is defined.
vi.mock('../../../../../src/modules/customField/custom-field-stix-utils', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../../src/modules/customField/custom-field-stix-utils')>(),
  getCustomFieldsStixFilterTesters: async () => ({}),
}));
vi.mock('../../../../../src/database/cache', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../../src/database/cache')>(),
  getEntitiesMapFromCache: vi.fn(),
  getEntityFromCache: vi.fn(),
}));
vi.mock('../../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../../src/database/middleware-loader')>(),
  fullEntitiesList: vi.fn(),
  fullRelationsList: vi.fn(),
}));

const LABEL_ID = 'label-internal-id';

let testerKeys: Set<string>;

beforeAll(async () => {
  testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(testContext, SYSTEM_USER)));
});

afterEach(() => {
  vi.resetAllMocks();
});

/**
 * Evaluate a rule for the malware of the fixtures.
 *
 * @param rule The rule.
 * @param elements The batch elements.
 * @returns The result of the rule.
 */
const evaluateForMalware = (rule: ParsedPirRule, elements: BatchElement[]) => {
  const criterion = buildCriterion('c1', 'and', ['Malware'], [rule]);
  const pir = buildPir([criterion]);

  return evaluateRule(
    testContext,
    pir,
    criterion,
    0,
    buildRuleProfile(rule, testerKeys),
    [{ id: MALWARE.id, entityType: MALWARE.type }],
    elements,
    newPirEngineMetrics(pir.id),
  );
};

/**
 * Build the batch element of the update of the malware, carrying a label.
 *
 * @returns A batch element.
 */
const buildLabelledMalwareElement = (): BatchElement => ({
  id: MALWARE.id,
  kind: 'entity',
  entityType: MALWARE.type,
  deleted: false,
  created: false,
  stix: buildEntityStix(MALWARE, { labels: ['ransomware'] }),
  attributesChanged: true,
});

describe('Pir engine: evaluateRule() on an entity rule reading a label', () => {
  const labelled = buildRule('entity', buildFilterGroup('objectLabel', [LABEL_ID]));

  beforeEach(() => {
    // The platform settings, read to check the access of the PIR user to the payload.
    vi.mocked(cache.getEntityFromCache).mockResolvedValue({} as never);
  });

  it('answers from the payload when the label is in the resolved-filters cache', async () => {
    vi.mocked(cache.getEntitiesMapFromCache).mockResolvedValue(new Map([[LABEL_ID, { value: 'ransomware' }]]) as never);

    const result = await evaluateForMalware(labelled, [buildLabelledMalwareElement()]);

    expect([...result.keys()]).toEqual([MALWARE.id]);
    expect(middlewareLoader.fullEntitiesList).not.toHaveBeenCalled();
  });

  it('answers from Elasticsearch when the label is not in the resolved-filters cache yet', async () => {
    // Without the label in the cache, the payload check compares its internal id with the label names: false "no".
    vi.mocked(cache.getEntitiesMapFromCache).mockResolvedValue(new Map() as never);
    vi.mocked(middlewareLoader.fullEntitiesList).mockResolvedValue([{ internal_id: MALWARE.id }] as never);

    const result = await evaluateForMalware(labelled, [buildLabelledMalwareElement()]);

    expect([...result.keys()]).toEqual([MALWARE.id]);
  });
});

describe('Pir engine: evaluateRule() on an entity to flag with very many relationships', () => {
  // More items than the arguments a function call accepts.
  const RELATIONSHIP_COUNT = 200000;
  const relationships = Array.from({ length: RELATIONSHIP_COUNT }, (_, index) => ({
    internal_id: `relationship-${index}`,
    entity_type: 'uses',
    fromId: INTRUSION_SET.id,
    fromType: INTRUSION_SET.type,
    toId: MALWARE.id,
    toType: MALWARE.type,
    updated_at: '2026-12-30T00:00:00.000Z',
  }));

  /**
   * Build the rule "used by an intrusion set, read by dynamicFrom, or with a confidence of at least 90".
   *
   * @returns The rule.
   */
  const buildDynamicOrConfidentRule = () => {
    const alternatives: FilterGroup = {
      ...buildAndFilterGroup([['dynamicFrom', [buildFilterGroup('entity_type', ['Intrusion-Set'])]], ['confidence', ['90']]]),
      mode: 'or' as FilterGroup['mode'],
    };

    return buildRule('relationship', {
      ...buildFilterGroup('entity_type', ['uses']),
      filterGroups: [alternatives],
    }, 'to');
  };

  it('lists all its relationships', async () => {
    vi.mocked(middlewareLoader.fullRelationsList).mockResolvedValue(relationships as never);

    const result = await evaluateForMalware(buildRule('relationship', buildFilterGroup('entity_type', ['uses']), 'to'), []);

    expect(result.get(MALWARE.id)).toHaveLength(RELATIONSHIP_COUNT);
  });

  it('lists all its relationships matching a dynamic filter in an OR', async () => {
    // The first query lists the relationships of the entity to flag, the next ones match them by chunks of ids: the
    // first chunk alone gives them all here.
    vi.mocked(middlewareLoader.fullEntitiesList).mockResolvedValue([{ internal_id: INTRUSION_SET.id }] as never);
    vi.mocked(middlewareLoader.fullRelationsList)
      .mockResolvedValueOnce(relationships.slice(0, 1) as never)
      .mockResolvedValueOnce(relationships as never);

    const result = await evaluateForMalware(buildDynamicOrConfidentRule(), []);

    expect(result.get(MALWARE.id)).toHaveLength(RELATIONSHIP_COUNT);
  });
});
