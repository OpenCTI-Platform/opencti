import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  forgetDeletedPirsStreamMatchability,
  isPirMatchableOnStream,
  parsePirDecisionsBatchSize,
  PIR_NOT_MATCHABLE_WARNING_INTERVAL,
  pirManagerHandler,
} from '../../../src/manager/pirManager';
import { type BasicStoreEntityPir, ENTITY_TYPE_PIR, type ParsedPir } from '../../../src/modules/pir/pir-types';
import { PirType } from '../../../src/generated/graphql';
import { testContext } from '../../utils/testQuery';
import { logApp } from '../../../src/config/conf';
import { checkSavedFilterGroupForStixMatch } from '../../../src/utils/filtering/filtering-stix/stix-filtering';
import { getEntitiesListFromCache } from '../../../src/database/cache';
import { fetchStreamEventsRangeFromEventId } from '../../../src/database/stream/stream-handler';

// The custom field testers are read from the cache, not available in unit tests: no custom field is defined.
vi.mock('../../../src/modules/customField/custom-field-stix-utils', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../src/modules/customField/custom-field-stix-utils')>(),
  getCustomFieldsStixFilterTesters: async () => ({}),
}));

// Spy on the filters check, to count the checks and to make it fail with another error than an invalid filter.
vi.mock('../../../src/utils/filtering/filtering-stix/stix-filtering', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/utils/filtering/filtering-stix/stix-filtering')>();
  return { ...original, checkSavedFilterGroupForStixMatch: vi.fn(original.checkSavedFilterGroupForStixMatch) };
});

// The PIRs are read from the cache, the stream is not read: both are spied on in the pirManagerHandler tests.
vi.mock('../../../src/database/cache', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/database/cache')>();
  return { ...original, getEntitiesListFromCache: vi.fn(original.getEntitiesListFromCache) };
});
vi.mock('../../../src/database/stream/stream-handler', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../src/database/stream/stream-handler')>();
  return { ...original, fetchStreamEventsRangeFromEventId: vi.fn(original.fetchStreamEventsRangeFromEventId) };
});

/**
 * Build a parsed PIR with one criterion holding one relationship rule.
 *
 * @param pirId The id of the PIR.
 * @param pirFilterKey The key of its global filter.
 * @param ruleFilters The filters of its rule, a payload-answerable rule (targets ∧ toId) by default.
 * @returns The PIR.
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
    weight: 1,
    subject_types: ['Malware'],
    mode: 'and',
    rules: [{
      kind: 'relationship',
      subject_side: 'from',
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

    it('should not check the rules answered from Elasticsearch', async () => {
      const malwareTypesRule = {
        mode: 'and',
        filters: [{ key: ['malware_types'], values: ['trojan'], operator: 'eq', mode: 'or' }],
        filterGroups: [],
      };
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-elastic-rule', 'confidence', malwareTypesRule))).toBe(true);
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
      expect(warnSpy.mock.calls[0][1]).toMatchObject({ pirId: 'pir-rule', filtersLocation: 'pir_criteria[0].rules[0]' });
    });

    it('should reject a Pir with a Pir filter key not supported in stix matching', async () => {
      expect(await isPirMatchableOnStream(testContext, buildPir('pir-filters', 'regardingOf'))).toBe(false);
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(warnSpy.mock.calls[0][1]).toMatchObject({ pirId: 'pir-filters', filtersLocation: 'pir_filters' });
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

  describe('Function pirManagerHandler()', () => {
    let warnSpy: ReturnType<typeof vi.spyOn>;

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
      const oldShapePir = {
        ...toStoredPir(buildPir('pir-old-shape')),
        pir_criteria: [{
          filters: JSON.stringify({ mode: 'and', filters: [], filterGroups: [] }),
          weight: 1,
        }],
      } as unknown as BasicStoreEntityPir;
      const unparsablePir = toStoredPir(buildPir('pir-unparsable'));
      unparsablePir.pir_criteria[0].rules[0].filters = 'not a filter group';
      vi.mocked(getEntitiesListFromCache).mockImplementation(async (_context, _user, type) => {
        return (type === ENTITY_TYPE_PIR ? [oldShapePir, rulesPir, unparsablePir] : []) as never;
      });

      await pirManagerHandler();
      await pirManagerHandler();

      // Only the Pir of the rules shape reads the stream, on each run.
      expect(fetchStreamEventsRangeFromEventId).toHaveBeenCalledTimes(2);
      // The skipped Pirs are reported once, not on every run.
      const warnings = (warnSpy.mock.calls as unknown[][]).map((call) => call[1] as { pirId?: string; reason?: string });
      expect(warnings.map((warning) => warning.pirId).sort()).toEqual(['pir-old-shape', 'pir-unparsable']);
      expect(warnings.find((warning) => warning.pirId === 'pir-old-shape')).toEqual({
        pirId: 'pir-old-shape',
        reason: 'criteria without rules (old shape)',
      });
    });
  });
});

describe('parsePirDecisionsBatchSize', () => {
  it('keeps an integer of at least 1', () => {
    expect(parsePirDecisionsBatchSize(1)).toBe(1);
    expect(parsePirDecisionsBatchSize(50)).toBe(50);
    expect(parsePirDecisionsBatchSize('300')).toBe(300);
  });

  it('falls back to 200 for any other value', () => {
    [undefined, null, '', 'abc', 0, -1, -50, 2.5, '0', '-3', Number.NaN, Number.POSITIVE_INFINITY].forEach((value) => {
      expect({ value, size: parsePirDecisionsBatchSize(value) }).toEqual({ value, size: 200 });
    });
  });
});
