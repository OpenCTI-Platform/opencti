import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  forgetDeletedPirsStreamMatchability,
  isPirMatchableOnStream,
  parsePirDecisionsBatchSize,
  parsePirForStream,
  PIR_NOT_MATCHABLE_WARNING_INTERVAL,
  pirManagerHandler,
  processStreamEventsForPir,
} from '../../../src/manager/pirManager';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR, type ParsedPir } from '../../../src/modules/pir/pir-types';
import { PirType } from '../../../src/generated/graphql';
import { testContext } from '../../utils/testQuery';
import { logApp } from '../../../src/config/conf';
import { checkSavedFilterGroupForStixMatch } from '../../../src/utils/filtering/filtering-stix/stix-filtering';
import { getEntitiesListFromCache } from '../../../src/database/cache';
import { fetchStreamEventsRangeFromEventId } from '../../../src/database/stream/stream-handler';
import type { DataEvent, SseEvent } from '../../../src/types/event';
import { evaluatePirBatch } from '../../../src/modules/pir/engine/pir-engine';

// The custom field testers are read from the cache, not available in unit tests: no custom field is defined.
vi.mock('../../../src/modules/customField/custom-field-stix-utils', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../src/modules/customField/custom-field-stix-utils')>(),
  getCustomFieldsStixFilterTesters: async () => ({}),
}));

// Spy on the filters check, to count the checks and to make it fail with another error than an invalid filter.
vi.mock('../../../src/utils/filtering/filtering-stix/stix-filtering', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/utils/filtering/filtering-stix/stix-filtering')>();
  return {
    ...original,
    checkSavedFilterGroupForStixMatch: vi.fn(original.checkSavedFilterGroupForStixMatch),
  };
});

// The PIRs are read from the cache, the stream is not read: both are spied on in the pirManagerHandler tests.
vi.mock('../../../src/database/cache', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/database/cache')>();
  return {
    ...original,
    getEntitiesListFromCache: vi.fn(original.getEntitiesListFromCache),
  };
});
// The engine is spied on, to see what each batch is evaluated with.
vi.mock('../../../src/modules/pir/engine/pir-engine', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/modules/pir/engine/pir-engine')>();
  return {
    ...original,
    evaluatePirBatch: vi.fn(original.evaluatePirBatch),
  };
});
vi.mock('../../../src/database/stream/stream-handler', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/database/stream/stream-handler')>();
  return {
    ...original,
    fetchStreamEventsRangeFromEventId: vi.fn(original.fetchStreamEventsRangeFromEventId),
  };
});

/**
 * Build a parsed PIR with one criterion holding one relationship rule.
 *
 * @param pirId The id of the PIR.
 * @param pirFilterKey The key of its single global filter.
 * @param ruleFilters The filters of its rule, a payload-answerable rule (targets and toId) by default.
 * @returns The parsed PIR.
 */
const buildPir = (pirId: string, pirFilterKey = 'confidence', ruleFilters?: unknown) => ({
  id: pirId,
  pir_type: PirType.ThreatLandscape,
  pir_filters: {
    mode: 'and',
    filters: [{ key: [pirFilterKey], values: ['50'], operator: 'gte', mode: 'or' }],
    filterGroups: [],
  },
  pir_criteria: [{
    id: 'criterion-id',
    name: 'Targets a location',
    weight: 1,
    entity_types_to_flag: ['Malware'],
    mode: 'and',
    rules: [{
      kind: 'relationship',
      relationship_side: 'from',
      filters: ruleFilters ?? {
        mode: 'and',
        filters: [
          { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
          { key: ['toId'], values: ['location-id'], operator: 'eq', mode: 'or' },
        ],
        filterGroups: [],
      },
    }],
  }],
} as unknown as ParsedPir);

/**
 * Turn a parsed PIR into a stored PIR, its filters serialized.
 *
 * @param pir The parsed PIR.
 * @returns The PIR, as stored.
 */
const toStoredPir = (pir: ParsedPir) => ({
  ...pir,
  internal_id: pir.id,
  lastEventId: '1000-0',
  pir_filters: JSON.stringify(pir.pir_filters),
  pir_criteria: pir.pir_criteria.map((criterion) => ({
    ...criterion,
    rules: criterion.rules.map((rule) => ({
      ...rule,
      filters: JSON.stringify(rule.filters),
    })),
  })),
} as unknown as BasicStoreEntityPir);

/**
 * Build a stored PIR whose criteria are in the old shape: filters and weight, without rules.
 *
 * @param pirId The id of the PIR.
 * @returns The PIR, as stored.
 */
const buildOldShapePir = (pirId: string) => ({
  ...toStoredPir(buildPir(pirId)),
  pir_criteria: [{
    filters: JSON.stringify({
      mode: 'and',
      filters: [],
      filterGroups: [],
    }),
    weight: 1,
  }],
} as unknown as BasicStoreEntityPir);

describe('Pir manager', () => {
  describe('Function isPirMatchableOnStream()', () => {
    let warnSpy: ReturnType<typeof vi.spyOn>;

    beforeEach(() => {
      warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
      vi.mocked(checkSavedFilterGroupForStixMatch).mockClear();
    });

    afterEach(() => {
      warnSpy.mockRestore();
      vi.useRealTimers();
      forgetDeletedPirsStreamMatchability([]);
    });

    it('should check the Pir filters and the rules answered from the payload', async () => {
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-ui'))).toBe(true);
      expect(warnSpy).not.toHaveBeenCalled();
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(2);
    });

    it('should check an entity rule answered from the payload', async () => {
      const labelRule = {
        mode: 'and',
        filters: [{ key: ['objectLabel'], values: ['label-id'], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      };
      const pir = buildPir('pir-entity-rule', 'confidence', labelRule);
      pir.pir_criteria[0].rules[0] = {
        kind: 'entity',
        filters: pir.pir_criteria[0].rules[0].filters,
      };

      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(2);
      expect(vi.mocked(checkSavedFilterGroupForStixMatch).mock.calls[1][2]).toEqual(labelRule);
    });

    it('should not check the rules answered from Elasticsearch', async () => {
      const regardingOfRule = {
        mode: 'and',
        filters: [{
          key: ['regardingOf'],
          values: [{ key: 'relationship_type', values: ['uses'] }],
          operator: 'eq',
          mode: 'or',
        }],
        filterGroups: [],
      };
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-elastic-rule', 'confidence', regardingOfRule))).toBe(true);
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(1);
    });

    it('should reject a Pir with a payload rule not supported in stix matching', async () => {
      const multipleKeysRule = {
        mode: 'and',
        filters: [{ key: ['entity_type', 'toId'], values: ['targets'], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      };
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-rule', 'confidence', multipleKeysRule))).toBe(false);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(warnSpy.mock.calls[0][1]).toMatchObject({
        pirId: 'pir-rule',
        filtersLocation: 'pir_criteria[0].rules[0]',
      });
    });

    it('should check a relationship rule with dynamicTo as the engine matches it on the payload', async () => {
      const dynamicToRule = {
        mode: 'and',
        filters: [
          { key: ['entity_type'], values: ['targets'], operator: 'eq', mode: 'or' },
          {
            key: ['dynamicTo'],
            values: [{
              mode: 'and',
              filters: [{ key: ['entity_type'], values: ['Sector'], operator: 'eq', mode: 'or' }],
              filterGroups: [],
            }],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [],
      };
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-dynamic-rule', 'confidence', dynamicToRule))).toBe(true);
      expect(warnSpy).not.toHaveBeenCalled();
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(2);
      // The dynamic filter is replaced by a filter on the entity type, as once its end is looked up.
      const checkedRule = vi.mocked(checkSavedFilterGroupForStixMatch).mock.calls[1][2];
      expect(checkedRule.filters.map((filter) => filter.key)).toEqual([['entity_type'], ['entity_type']]);
    });

    it('should reject a Pir with a dynamicTo relationship rule holding a filter not supported in stix matching', async () => {
      const multipleKeysDynamicToRule = {
        mode: 'and',
        filters: [
          { key: ['entity_type', 'toId'], values: ['targets'], operator: 'eq', mode: 'or' },
          {
            key: ['dynamicTo'],
            values: [{
              mode: 'and',
              filters: [{ key: ['entity_type'], values: ['Sector'], operator: 'eq', mode: 'or' }],
              filterGroups: [],
            }],
            operator: 'eq',
            mode: 'or',
          },
        ],
        filterGroups: [],
      };
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-dynamic-rule-multiple-keys', 'confidence', multipleKeysDynamicToRule))).toBe(false);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      const [, meta] = warnSpy.mock.calls[0] as [string, { cause: { extensions: Record<string, unknown> }; pirId: string; filtersLocation: string }];
      expect(meta).toMatchObject({
        pirId: 'pir-dynamic-rule-multiple-keys',
        filtersLocation: 'pir_criteria[0].rules[0]',
      });
      // Only the key is kept in the cause, never the filter values.
      expect(meta.cause.extensions).toEqual({ code: 'UNSUPPORTED_ERROR', data: { key: '["entity_type","toId"]' } });
    });

    it('should accept a Pir with a filter on a deleted custom field, as stix matching does', async () => {
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-deleted-cf', 'x_opencti_cf_deleted'))).toBe(true);
    });

    it('should reject a Pir with a Pir filter key not supported in stix matching, and log the key without the values', async () => {
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-filters', 'regardingOf'))).toBe(false);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      const [message, meta] = warnSpy.mock.calls[0] as [string, { cause: { message: string; extensions: Record<string, unknown> }; pirId: string; filtersLocation: string }];
      expect(message).toEqual('[OPENCTI-MODULE] Pir filters cannot be evaluated on stream events, Pir skipped');
      expect(meta.pirId).toEqual('pir-filters');
      expect(meta.filtersLocation).toEqual('pir_filters');
      expect(meta.cause.message).toEqual('Stix filtering is not compatible with the provided filter key');
      expect(meta.cause.extensions).toEqual({ code: 'UNSUPPORTED_ERROR', data: { key: '["regardingOf"]' } });
    });

    it('should check the filters of a Pir only once', async () => {
      const pir = buildPir('pir-checked-once');
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(2);
    });

    it('should check the filters of a Pir again once the Pir has been forgotten', async () => {
      const pir = buildPir('pir-forgotten');
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
      forgetDeletedPirsStreamMatchability(['pir-forgotten']);
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(2);
      forgetDeletedPirsStreamMatchability(['another-pir']);
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
      expect(checkSavedFilterGroupForStixMatch).toHaveBeenCalledTimes(4);
    });

    it('should warn again about a skipped Pir only after the warning interval', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      const pir = buildPir('pir-warned', 'regardingOf');
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(false);
      vi.advanceTimersByTime(PIR_NOT_MATCHABLE_WARNING_INTERVAL - 1);
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(false);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      vi.advanceTimersByTime(1);
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(false);
      expect(warnSpy).toHaveBeenCalledTimes(2);
    });

    it('should throw an error that is not about an invalid filter, and check the Pir again next time', async () => {
      const pir = buildPir('pir-other-error');
      vi.mocked(checkSavedFilterGroupForStixMatch).mockRejectedValueOnce(new Error('Cache not available'));
      await expect(isPirMatchableOnStream(testContext, pir)).rejects.toThrow('Cache not available');
      expect(warnSpy).not.toHaveBeenCalled();
      expect(await isPirMatchableOnStream(testContext, pir)).toBe(true);
    });
  });

  describe('Function parsePirForStream()', () => {
    let warnSpy: ReturnType<typeof vi.spyOn>;

    beforeEach(() => {
      warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    });

    afterEach(() => {
      warnSpy.mockRestore();
      vi.useRealTimers();
      forgetDeletedPirsStreamMatchability([]);
    });

    it('should parse a Pir whose criteria are in the rules shape', () => {
      const pir = buildPir('pir-parsed');

      expect(parsePirForStream(toStoredPir(pir))).toMatchObject({
        id: 'pir-parsed',
        pir_filters: pir.pir_filters,
        pir_criteria: pir.pir_criteria,
      });
      expect(warnSpy).not.toHaveBeenCalled();
    });

    it('should skip a Pir whose criteria are in the old shape, and warn again only after the warning interval', () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      const oldShapePir = buildOldShapePir('pir-old-shape-interval');

      expect(parsePirForStream(oldShapePir)).toBeNull();
      vi.advanceTimersByTime(PIR_NOT_MATCHABLE_WARNING_INTERVAL - 1);
      expect(parsePirForStream(oldShapePir)).toBeNull();
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(warnSpy.mock.calls[0]).toEqual([
        '[OPENCTI-MODULE] Pir criteria are not in the rules shape, Pir skipped',
        {
          pirId: 'pir-old-shape-interval',
          reason: 'criteria without rules (old shape)',
        },
      ]);
      vi.advanceTimersByTime(1);
      expect(parsePirForStream(oldShapePir)).toBeNull();
      expect(warnSpy).toHaveBeenCalledTimes(2);
    });

    it('should warn again about a skipped Pir once it has been forgotten', () => {
      const oldShapePir = buildOldShapePir('pir-old-shape-forgotten');

      expect(parsePirForStream(oldShapePir)).toBeNull();
      forgetDeletedPirsStreamMatchability(['pir-old-shape-forgotten']);
      expect(parsePirForStream(oldShapePir)).toBeNull();
      expect(warnSpy).toHaveBeenCalledTimes(1);
      forgetDeletedPirsStreamMatchability(['another-pir']);
      expect(parsePirForStream(oldShapePir)).toBeNull();
      expect(warnSpy).toHaveBeenCalledTimes(2);
    });
  });

  describe('Function pirManagerHandler()', () => {
    let warnSpy: ReturnType<typeof vi.spyOn>;

    beforeEach(() => {
      warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
      vi.mocked(fetchStreamEventsRangeFromEventId).mockImplementation(async (startEventId) => ({ lastEventId: startEventId }));
    });

    afterEach(() => {
      warnSpy.mockRestore();
      vi.mocked(getEntitiesListFromCache).mockReset();
      vi.mocked(fetchStreamEventsRangeFromEventId).mockReset();
      forgetDeletedPirsStreamMatchability([]);
    });

    it('should skip, with a warning, a Pir whose criteria are not in the rules shape or cannot be parsed', async () => {
      const rulesPir = toStoredPir(buildPir('pir-rules-shape'));
      const oldShapePir = buildOldShapePir('pir-old-shape');
      const unparsablePir = toStoredPir(buildPir('pir-unparsable'));
      unparsablePir.pir_criteria[0].rules[0].filters = 'not a filter group';
      vi.mocked(getEntitiesListFromCache).mockImplementation(async (_context, _user, type) => {
        return (type === ENTITY_TYPE_PIR ? [oldShapePir, rulesPir, unparsablePir] : []) as never;
      });

      await pirManagerHandler();
      await pirManagerHandler();

      // Only the Pir of the rules shape reads the stream, on each run.
      expect(fetchStreamEventsRangeFromEventId).toHaveBeenCalledTimes(2);
      expect(vi.mocked(fetchStreamEventsRangeFromEventId).mock.calls.map(([startEventId]) => startEventId)).toEqual([
        rulesPir.lastEventId,
        rulesPir.lastEventId,
      ]);
      // The skipped Pirs are reported once, not on every run.
      const warnings = (warnSpy.mock.calls as unknown[][]).map((call) => call[1] as { pirId?: string; reason?: string });
      expect(warnings.map((warning) => warning.pirId).sort()).toEqual(['pir-old-shape', 'pir-unparsable']);
      expect(warnings.find((warning) => warning.pirId === 'pir-old-shape')).toEqual({
        pirId: 'pir-old-shape',
        reason: 'criteria without rules (old shape)',
      });
      expect(warnings.find((warning) => warning.pirId === 'pir-unparsable')).toEqual({
        pirId: 'pir-unparsable',
        reason: 'filters cannot be parsed',
      });
    });

    it('should build the rule profiles of a Pir once per run, not on each batch', async () => {
      const pir = toStoredPir(buildPir('pir-two-batches'));
      vi.mocked(getEntitiesListFromCache).mockImplementation(async (_context, _user, type) => {
        return (type === ENTITY_TYPE_PIR ? [pir] : []) as never;
      });
      vi.mocked(evaluatePirBatch).mockResolvedValueOnce([]).mockResolvedValueOnce([]);
      const event = { id: '1000-0', event: 'create', data: {} } as unknown as SseEvent<DataEvent>;
      vi.mocked(fetchStreamEventsRangeFromEventId).mockImplementation(async (startEventId, callback) => {
        await callback([event], event.id);
        await callback([event], event.id);
        return { lastEventId: startEventId };
      });

      await pirManagerHandler();

      const [first, second] = vi.mocked(evaluatePirBatch).mock.calls;
      expect(first[2]).toBeInstanceOf(Map);
      expect(second[2]).toBe(first[2]);
    });
  });

  describe('Function processStreamEventsForPir()', () => {
    let debugSpy: ReturnType<typeof vi.spyOn>;

    /**
     * List the batch logs of the manager.
     *
     * @returns The metrics of each logged batch.
     */
    const batchLogs = () => (debugSpy.mock.calls as unknown[][])
      .filter(([message]) => message === '[OPENCTI-MODULE] PIR manager batch')
      .map(([, meta]) => (meta as { pir_batch: Record<string, unknown> }).pir_batch);

    beforeEach(() => {
      debugSpy = vi.spyOn(logApp, 'debug').mockImplementation(() => {});
    });

    afterEach(() => {
      debugSpy.mockRestore();
    });

    it('should do nothing for an empty batch', async () => {
      const pir = buildPir('pir-empty-batch');

      await processStreamEventsForPir(testContext, toStoredPir(pir), pir, new Map())([]);

      expect(batchLogs()).toEqual([]);
    });

    it('should log a batch whose events the engine ignores, without evaluating anything', async () => {
      const pir = buildPir('pir-ignored-batch');
      // A payload without the OpenCTI extension cannot be turned into a batch element.
      const event = {
        id: '1000-0',
        event: 'create',
        data: {
          version: '4',
          type: 'create',
          scope: 'external',
          origin: {},
          message: 'test',
          data: {
            id: 'malware--5a0b6b48-1bd3-4f19-8a5f-4ccf38b1d3c4',
            type: 'malware',
          },
        },
      } as unknown as SseEvent<DataEvent>;

      await processStreamEventsForPir(testContext, toStoredPir(pir), pir, new Map())([event]);

      expect(batchLogs()).toEqual([expect.objectContaining({
        pirId: 'pir-ignored-batch',
        events: 1,
        elasticQueries: 0,
        flags: 0,
        unflags: 0,
      })]);
    });
  });

  describe('Function parsePirDecisionsBatchSize()', () => {
    it('keeps an integer of at least 1, and falls back to 200 for any other value', () => {
      const values = [200, '50', 0, -1, 1.5, 'abc', undefined];

      expect(values.map((value) => parsePirDecisionsBatchSize(value))).toEqual([200, 50, 200, 200, 200, 200, 200]);
    });
  });
});
