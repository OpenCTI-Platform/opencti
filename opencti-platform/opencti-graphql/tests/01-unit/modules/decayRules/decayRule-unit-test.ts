import { describe, it, expect, vi } from 'vitest';
import moment from 'moment';
import {
  computeIndicatorDecayHistory,
  computeIndicatorDecayPatch,
  computeLivePoints,
  computeLiveScore,
  type IndicatorPatch,
  MAX_DECAY_HISTORY_POINTS,
} from '../../../../src/modules/indicator/indicator-domain';
import type { BasicStoreEntityIndicator, IndicatorDecayRule } from '../../../../src/modules/indicator/indicator-types';
import {
  type DecayRuleConfiguration,
  computeNextScoreReactionDate,
  computeScoreFromExpectedTime,
  computeTimeFromExpectedScore,
  computeScoreList,
  computeChartDecayAlgoSerie,
  type ComputeDecayChartInput,
  type DecayHistory,
  checkDecayRules,
} from '../../../../src/modules/decayRule/decayRule-domain';
import { ADMIN_USER, testContext } from '../../../../tests/utils/testQuery';
import { ENTITY_URL, ENTITY_IPV4_ADDR } from '../../../../src/schema/stixCyberObservable';
import * as cacheModule from '../../../../src/database/cache';
import * as stixFilteringModule from '../../../../src/utils/filtering/filtering-stix/stix-filtering';
import { UNTIL_END_STR } from '../../../../src/utils/format';

const indicator_fallback_applied_rule: IndicatorDecayRule = {
  decay_rule_id: 'fake-rule-id',
  decay_lifetime: 365,
  decay_pound: 1.0,
  decay_points: [80, 60, 40, 20],
  decay_revoke_score: 0,
};

const TEST_DEFAULT_DECAY_RULE: DecayRuleConfiguration = {
  id: 'test-defaut-rule',
  name: 'Default Decay Rule',
  description: 'Built-in decay rule for all indicators',
  decay_lifetime: 365, // 1 year
  decay_pound: 1.0,
  decay_points: [80, 60, 40, 20],
  decay_revoke_score: 0,
  decay_filters: undefined, // no filter means all
  order: 0,
  active: true,
};

describe('Decay formula testing', () => {
  it('should compute score', () => {
    const baseScore = 100;
    const compute20Score = computeScoreFromExpectedTime(baseScore, 20, TEST_DEFAULT_DECAY_RULE);
    expect(Math.round(compute20Score)).toBe(62);
    const compute28Score = computeScoreFromExpectedTime(baseScore, 28, TEST_DEFAULT_DECAY_RULE);
    expect(Math.round(compute28Score)).toBe(58);
    const compute31Score = computeScoreFromExpectedTime(baseScore, 31, TEST_DEFAULT_DECAY_RULE);
    expect(Math.round(compute31Score)).toBe(56);
    const compute366Score = computeScoreFromExpectedTime(baseScore, 366, TEST_DEFAULT_DECAY_RULE);
    expect(Math.round(compute366Score)).toBe(0);
    const computeBadScore = computeScoreFromExpectedTime(baseScore, -5, TEST_DEFAULT_DECAY_RULE);
    expect(Math.round(computeBadScore)).toBe(100);
  });

  it('should compute score and time', () => {
    const baseScore = 100;
    const compute20Score = computeScoreFromExpectedTime(baseScore, 20, TEST_DEFAULT_DECAY_RULE);
    expect(Math.round(computeTimeFromExpectedScore(baseScore, compute20Score, TEST_DEFAULT_DECAY_RULE))).toBe(20);
  });

  it('should compute score and time for fast rule', () => {
    const customRule = {
      decay_lifetime: 10, // 10 days
      decay_pound: 1,
      decay_points: [90, 80, 70, 60, 50, 40, 30],
      decay_revoke_score: 0,
    };
    const baseScore = 90;
    const computeScore = computeScoreFromExpectedTime(baseScore, 0.350, customRule);
    const computeTime = computeTimeFromExpectedScore(baseScore, computeScore, customRule);
    expect(computeTime).toBeCloseTo(0.350, 3);
  });

  it('should find the next reaction date', () => {
    const startDate = moment('2023-01-01');

    // GIVEN a decay based on fallback, WHEN stable score is the last reaction point
    let nextReactionDate = computeNextScoreReactionDate(100, 20, TEST_DEFAULT_DECAY_RULE, startDate);
    // THEN the next reaction date should be the revoke day, 1 year after the start date.
    expect((moment(nextReactionDate)).format('YYYY-MM-DD'), 'Next reaction date should be the revoke date.').toBe('2024-01-01');

    // GIVEN a decay based on fallback, WHEN stable score is the first stable score
    nextReactionDate = computeNextScoreReactionDate(100, 100, TEST_DEFAULT_DECAY_RULE, startDate);
    // THEN the next reaction date should be the one for score 80 => after 2.9 days
    expect((moment(nextReactionDate)).format('YYYY-MM-DD'), 'Next reaction date should be after two days').toBe('2023-01-03');
    const expected80ScoreDays = computeTimeFromExpectedScore(100, 80, TEST_DEFAULT_DECAY_RULE);
    expect(expected80ScoreDays).toBeCloseTo(2.9, 1);
  });
});

describe('Decay update testing', () => {
  it('should move to next score and update next reaction date for default rule', () => {
    // GIVEN an Indicator with decay that is on the first decay point and has next reaction point
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      decay_applied_rule: indicator_fallback_applied_rule,
      decay_base_score: 100,
      x_opencti_score: 50,
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
      decay_history: [{
        updated_at: moment().subtract('5', 'days').toDate(),
        score: 50,
        updated_by: ADMIN_USER.id,
      }],
    };

    // WHEN next reaction point is computed
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator);

    // THEN
    expect(patchResult?.revoked, 'This indicator should not be revoked.').toBeUndefined();
    expect(patchResult?.x_opencti_score, 'This indicator should be updated to next score (50 -> 40).').toBe(40);
    expect(patchResult?.decay_next_reaction_date, 'This indicator should have a new reaction date.').toBeDefined();
    expect(patchResult?.decay_history?.length, 'This indicator should have one more history data.').toBe(2);
    expect(patchResult?.decay_history?.at(1)?.score, 'This indicator should have one more history data.').toBe(40);
  });

  it('should move to next score and update next reaction date', () => {
    // GIVEN an Indicator with decay that is on the first decay point and has next reaction point
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 100,
      decay_base_score: 100,
      decay_history: [],
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
      decay_applied_rule: {
        decay_rule_id: 'decay-test-next-score',
        decay_lifetime: 30,
        decay_points: [100, 80, 50, 20],
        decay_pound: 0.5,
        decay_revoke_score: 10,
      },
    };

    // WHEN next reaction point is computed
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator);

    // THEN
    expect(patchResult?.revoked, 'This indicator should not be revoked.').toBeUndefined();
    expect(patchResult?.x_opencti_score, 'This indicator should be updated to next score (100 -> 80).').toBe(80);
    expect(patchResult?.decay_next_reaction_date, 'This indicator should have a new reaction date.').toBeDefined();
    expect(patchResult?.decay_history?.length, 'This indicator should have one more history data.').toBe(1);
    expect(patchResult?.decay_history?.at(0)?.score, 'This indicator should have one more history data.').toBe(80);
  });

  it('should be revoked when revoke score is reached', () => {
    // GIVEN an Indicator with decay that is on the last decay point and has next a revoke score
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 20,
      decay_base_score: 100,
      decay_history: [
        { updated_at: new Date(2023, 1), score: 100, updated_by: ADMIN_USER.id },
      ],
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
      decay_applied_rule: {
        decay_rule_id: 'decay-test-next-score',
        decay_lifetime: 30,
        decay_points: [100, 80, 50, 20],
        decay_pound: 0.5,
        decay_revoke_score: 10,
      },
    };

    // WHEN next reaction point is computed
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator);

    // THEN
    expect(patchResult?.revoked, 'This indicator should be revoked.').toBeTruthy();
    expect(patchResult?.x_opencti_detection, 'When revoked, detection must be set to false.').toBe(false);
    expect(patchResult?.x_opencti_score, 'This indicator should be updated to revoke score.').toBe(10);
    expect(patchResult?.decay_next_reaction_date, 'This indicator should not have a next reaction date.').toBeUndefined();
    expect(patchResult?.decay_history?.length, 'This indicator should have one more history data.').toBe(2);
  });

  it('should revoke when current score is already lower than revoke score', () => {
    // GIVEN an Indicator with a stable score that is already lower than revoke score
    // use case that should not happen with a normal usage
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 30,
      decay_base_score: 100,
      decay_history: [],
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
      decay_applied_rule: {
        decay_rule_id: 'decay-test-next-score',
        decay_lifetime: 30,
        decay_points: [100, 80, 50, 20],
        decay_pound: 0.5,
        decay_revoke_score: 50,
      },
    };

    // WHEN next reaction point is computed
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator);

    // THEN
    expect(patchResult?.revoked, 'This indicator should be revoked.').toBeTruthy();
    expect(patchResult?.x_opencti_detection, 'When revoked, detection must be set to false.').toBe(false);
    expect(patchResult?.x_opencti_score, 'This indicator should be updated to revoke score.').toBe(20);
    expect(patchResult?.decay_next_reaction_date, 'This indicator should not have a next reaction date.').toBeUndefined();
  });

  it('should revoke when revoke score is higher than all decay points', () => {
    // GIVEN an Indicator with revoke score higher than all decay points
    // use case that should not happen with a normal usage
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 50,
      decay_base_score: 100,
      decay_history: [],
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
      decay_applied_rule: {
        decay_rule_id: 'decay-test-next-score',
        decay_lifetime: 30,
        decay_points: [80, 50, 20],
        decay_pound: 0.5,
        decay_revoke_score: 100,
      },
    };

    // WHEN next reaction point is computed
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator) as IndicatorPatch;

    // THEN
    expect(patchResult.revoked, 'This indicator should be revoked.').toBeTruthy();
    expect(patchResult?.x_opencti_detection, 'When revoked, detection must be set to false.').toBe(false);
    expect(patchResult.x_opencti_score, 'This indicator should be updated to revoke score.').toBe(20);
    expect(patchResult.decay_next_reaction_date, 'This indicator should not have a next reaction date.').toBeUndefined();
  });

  it('should do nothing when decay rule is null', () => {
    // GIVEN an Indicator with no decay rule
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 50,
      decay_base_score: 100,
      decay_history: [],
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
    };

    // WHEN next reaction point is computed
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator) as IndicatorPatch;

    // THEN
    expect(patchResult, 'No database operation should be done.').toBeNull();
  });

  it('should not decay nor revoke an indicator that received a decay exclusion rule after its decay rule', () => {
    // GIVEN an Indicator created with a decay rule, then upserted by a source matching a decay exclusion rule
    // (issue #19199): it carries both decay_applied_rule and decay_exclusion_applied_rule
    const indicatorInput: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 90,
      decay_base_score: 24,
      decay_history: [],
      revoked: false,
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
      decay_applied_rule: {
        decay_rule_id: 'decay-test-next-score',
        decay_lifetime: 30,
        decay_points: [100, 80, 50, 20],
        decay_pound: 0.5,
        decay_revoke_score: 25,
      },
      decay_exclusion_applied_rule: {
        decay_exclusion_id: 'decay-exclusion-test',
        decay_exclusion_name: 'StixFile exclusion',
        decay_exclusion_created_at: new Date().toISOString(),
        decay_exclusion_observable_types: ['StixFile'],
      },
    };

    // WHEN the decay manager computes the next step
    const patchResult = computeIndicatorDecayPatch(testContext, ADMIN_USER, indicatorInput as BasicStoreEntityIndicator) as IndicatorPatch;

    // THEN the exclusion wins: no score change, no revocation, and the next reaction date is reset
    expect(patchResult.revoked, 'An excluded indicator must not be revoked by decay.').toBeUndefined();
    expect(patchResult.x_opencti_score, 'An excluded indicator must keep its score.').toBeUndefined();
    expect(patchResult.decay_history, 'No decay history point must be added.').toBeUndefined();
    expect(patchResult.decay_next_reaction_date, 'The next reaction date must be reset so the decay manager stops selecting it.').toBeNull();
    expect(patchResult.valid_until, 'The decay revoke date must be lifted so the expiration manager does not revoke it.').toBe(UNTIL_END_STR);
  });
});

describe('Decay history trimming testing', () => {
  it('should only keep MAX_DECAY_HISTORY_POINTS entries in decay history', () => {
    const currentDecayHistory = [];
    const nowDate = new Date();
    for (let i = 0; i < 1000; i += 1) {
      const decayHistoryPoint: DecayHistory = { updated_at: nowDate, score: i, updated_by: ADMIN_USER.id };
      currentDecayHistory.push(decayHistoryPoint);
    }
    const newDecayHistoryPoint: DecayHistory = { updated_at: nowDate, score: -1, updated_by: ADMIN_USER.id };
    const trimmedDecayHistory = computeIndicatorDecayHistory(currentDecayHistory, newDecayHistoryPoint);

    expect(trimmedDecayHistory.length).toBe(MAX_DECAY_HISTORY_POINTS);
    const firstDecayPoint = trimmedDecayHistory[0];
    expect(firstDecayPoint.score).toBe(0);
    const lastTrimmedDecayHistoryPoint = trimmedDecayHistory[trimmedDecayHistory.length - 1];
    expect(lastTrimmedDecayHistoryPoint.score).toBe(-1);
  });
});

describe('Decay live detailed data testing (subset of indicatorDecayDetails query)', () => {
  it('should compute live score correctly', () => {
    const indicator: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 100,
      decay_base_score: 100,
      decay_base_score_date: moment().subtract('5', 'days').toDate(),
      decay_applied_rule: indicator_fallback_applied_rule,
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
    };

    const liveScore = computeLiveScore(indicator as BasicStoreEntityIndicator);
    expect(liveScore).toBe(76);
  });

  it('should live score be equals to stable when decay_base_score_date is missing', () => {
    const indicator: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 42,
      decay_base_score: 100,
      decay_base_score_date: undefined,
      decay_history: [],
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
    };
    const liveScore = computeLiveScore(indicator as BasicStoreEntityIndicator);
    expect(liveScore, 'The live score should be = score when data required for computation are missing.').toBe(42);
  });

  it('should next reaction point be updated when score is lower than max reaction score', () => {
    const indicator: Partial<BasicStoreEntityIndicator> = {
      x_opencti_score: 42,
      decay_base_score: 100,
      decay_base_score_date: moment().subtract('5', 'days').toDate(),
      decay_history: [],
      decay_applied_rule: indicator_fallback_applied_rule,
      valid_from: moment().subtract('5', 'days').toDate(),
      valid_until: moment().add('5', 'days').toDate(),
    };

    const result = computeLivePoints(indicator as BasicStoreEntityIndicator);
    expect(result[0].score, 'The live score should be = score when data required for computation are missing.').toBe(40);
  });
});

describe('Decay chart data generation', () => {
  it('should compute score list correctly', () => {
    const result: number[] = computeScoreList(81);

    expect(result.length).toBe(82); // from 81 to zero included
    expect(result[0]).toBe(81);
    expect(result[81]).toBe(0);
  });

  it('should compute nothing for score < 0', () => {
    const result: number[] = computeScoreList(-12);
    expect(result.length).toBe(0);
  });

  it('should compute live score serie correctly', () => {
    // YYYY-MM-DDTHH:mm:ss.sss
    const startDate = new Date('2023-12-15T00:00:00.000');

    const computedScoreList: number[] = computeScoreList(100);

    const computeChartInput: ComputeDecayChartInput = {
      decayBaseScore: 100,
      decayBaseScoreDate: startDate,
      decayRule: indicator_fallback_applied_rule,
      scoreList: computedScoreList,
      decayHistory: [],
    };
    const result = computeChartDecayAlgoSerie(computeChartInput);

    expect(result[0].score).toBe(100);
    expect(moment(result[0].updated_at).format('DD/MM/YYYY'), 'Base core 100 should be at start date').toBe('15/12/2023');

    expect(result[25].score).toBe(75);
    expect(moment(result[25].updated_at).format('DD/MM/YYYY'), 'expect 1').toBe('20/12/2023');

    expect(result[50].score).toBe(50);
    expect(moment(result[50].updated_at).format('DD/MM/YYYY'), 'expect 1').toBe('29/01/2024');

    expect(result[100].score).toBe(0);
    expect(moment(result[100].updated_at).format('DD/MM/YYYY'), 'expect 1').toBe('14/12/2024');
  });

  it('should compute live score serie with Decay reset', () => {
    const computedScoreList: number[] = computeScoreList(99);
    const computeChartInput: ComputeDecayChartInput = {
      decayBaseScore: 99,
      decayBaseScoreDate: moment().subtract('5', 'days').toDate(),
      decayRule: indicator_fallback_applied_rule,
      scoreList: computedScoreList,
      decayHistory: [
        {updated_at: moment().subtract('10', 'days').toDate(), score: 100}, // score in time before decay reset
        {updated_at: moment().subtract('8', 'days').toDate(), score: 80}, // score in time before decay reset
        {updated_at: moment().subtract('5', 'days').toDate(), score: 99}, // reset at D-5
        {updated_at: moment().subtract('4', 'days').toDate(), score: 70}, // reaction after reset
      ],
    };

    const result = computeChartDecayAlgoSerie(computeChartInput);
    expect(result.length, 'Chart should have 100 point for the current decay, + 2 back in the past').toBe(104);

    // Verify that's it's ordered by Date, with some sample.
    const orderedDataByDateAsc = [...result].sort((a, b) => (a.updated_at?.getTime() || 0) - (b.updated_at?.getTime() || 0));
    expect(result[0].updated_at).toBe(orderedDataByDateAsc[0].updated_at);
    expect(result[1].updated_at).toBe(orderedDataByDateAsc[1].updated_at);
    expect(result[2].updated_at).toBe(orderedDataByDateAsc[2].updated_at);
    expect(result[50].updated_at).toBe(orderedDataByDateAsc[50].updated_at);
    expect(result[100].updated_at).toBe(orderedDataByDateAsc[100].updated_at);
    expect(result[101].updated_at).toBe(orderedDataByDateAsc[101].updated_at);
  });

  it('should compute live score serie when every decay history point precedes the decay base score date', () => {
    const tenDaysAgo = moment().subtract('10', 'days').toDate();
    const eightDaysAgo = moment().subtract('8', 'days').toDate();
    const decayBaseScoreDate = moment().subtract('2', 'days').toDate();
    const computeChartInput: ComputeDecayChartInput = {
      decayBaseScore: 60,
      decayBaseScoreDate,
      decayRule: indicator_fallback_applied_rule,
      scoreList: computeScoreList(60),
      decayHistory: [
        {updated_at: tenDaysAgo, score: 100},
        {updated_at: eightDaysAgo, score: 80},
      ],
    };

    const result = computeChartDecayAlgoSerie(computeChartInput);
    // 61 decay points (60 to 0) + 4 history points: 100 kept until -8d, then 80 kept until the base date
    expect(result.length).toBe(61 + 4);
    expect(result[0]).toEqual({updated_at: tenDaysAgo, score: 100});
    expect(result[1]).toEqual({updated_at: eightDaysAgo, score: 100});
    expect(result[2]).toEqual({updated_at: eightDaysAgo, score: 80});
    expect(result[3]).toEqual({updated_at: decayBaseScoreDate, score: 80});
    // The history meets the curve at the base date: the score steps down from 80 to 60, it does not slope
    expect(result[4].score).toBe(60);
    expect(result[4].updated_at.getTime()).toBe(decayBaseScoreDate.getTime());
    // The points are in date order
    for (let i = 1; i < result.length; i += 1) {
      expect(result[i].updated_at.getTime()).toBeGreaterThanOrEqual(result[i - 1].updated_at.getTime());
    }
  });
});

describe('checkDecayRules testing', () => {
  it('should return matching decay rule with the highest priority (order)', async () => {
    // Mock the rules cache to return some active rules and one inactive
    const getEntitiesMock = vi.spyOn(cacheModule, 'getEntitiesListFromCache').mockResolvedValue([
      { id: 'rule-low-priority', order: 1, active: true, decay_filters: '{"mode":"and", "filters":[]}' },
      { id: 'rule-high-priority', order: 5, active: true, decay_filters: '{"mode":"and", "filters":[]}' },
      { id: 'rule-inactive', order: 10, active: false, decay_filters: '{"mode":"and", "filters":[]}' },
    ] as any);

    // Mock filter group match to true so that both active rules match
    const filterGroupMock = vi.spyOn(stixFilteringModule, 'isStixMatchFilterGroup').mockResolvedValue(true);

    const indicatorInput = {
      entity_type: 'Indicator',
      x_opencti_main_observable_type: ENTITY_IPV4_ADDR,
    };

    const result = await checkDecayRules(testContext, ADMIN_USER, indicatorInput as any);

    // It should pick rule-high-priority instead of rule-low-priority, and ignore rule-inactive
    expect(result?.id).toBe('rule-high-priority');

    getEntitiesMock.mockRestore();
    filterGroupMock.mockRestore();
  });

  it('should return undefined if no rule matches', async () => {
    const getEntitiesMock = vi.spyOn(cacheModule, 'getEntitiesListFromCache').mockResolvedValue([
      { id: 'rule1', order: 1, active: true, decay_filters: '{"mode":"and", "filters":[]}' },
    ] as any);

    // Mock to false so it does not match
    const filterGroupMock = vi.spyOn(stixFilteringModule, 'isStixMatchFilterGroup').mockResolvedValue(false);

    const indicatorInput = {
      entity_type: 'Indicator',
      x_opencti_main_observable_type: ENTITY_URL,
    };

    const result = await checkDecayRules(testContext, ADMIN_USER, indicatorInput as any);

    expect(result).toBeUndefined();

    getEntitiesMock.mockRestore();
    filterGroupMock.mockRestore();
  });
});
