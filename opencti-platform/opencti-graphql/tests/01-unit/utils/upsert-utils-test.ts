import { describe, expect, it } from 'vitest';
import { buildUpdatePatchForUpsert, generateAttributesInputsForUpsert, isDateLimitSentinel, isStoredLimitDateKeptValid, mergeUpsertInputs } from '../../../src/utils/upsert-utils';
import { FROM_START_STR, UNTIL_END_STR } from '../../../src/utils/format';
import { ENTITY_TYPE_INDICATOR } from '../../../src/modules/indicator/indicator-types';
import { testContext } from '../../utils/testQuery';

const makeUser = () => ({
  id: 'test-user',
  no_creators: true,
});

describe('buildUpdatePatchForUpsert - indicator confidence gating', () => {
  it('should preserve lifecycle and metadata fields when confidence is lower', () => {
    const existingIndicator = {
      entity_type: ENTITY_TYPE_INDICATOR,
      standard_id: 'indicator--existing',
      confidence: 70,
      x_opencti_score: 70,
      valid_from: '2024-01-01T00:00:00.000Z',
      valid_until: '2024-03-01T00:00:00.000Z',
      revoked: true,
      decay_base_score: 70,
      decay_base_score_date: '2024-01-01T00:00:00.000Z',
      decay_applied_rule: { decay_rule_id: 'rule-existing' },
      decay_exclusion_applied_rule: undefined,
      decay_history: [{ score: 70, updated_by: 'source-a', updated_at: '2024-01-01T00:00:00.000Z' }],
      decay_next_reaction_date: '2024-01-15T00:00:00.000Z',
    };
    const incomingPatch = {
      confidence: 50,
      x_opencti_score: 80,
      valid_from: '2025-01-01T00:00:00.000Z',
      valid_until: '2025-04-01T00:00:00.000Z',
      revoked: false,
      decay_base_score: 80,
      decay_base_score_date: '2025-01-01T00:00:00.000Z',
      decay_applied_rule: { decay_rule_id: 'rule-new' },
      decay_history: [{ score: 80, updated_by: 'source-b', updated_at: '2025-01-01T00:00:00.000Z' }],
      decay_next_reaction_date: '2025-01-15T00:00:00.000Z',
    };

    const result = buildUpdatePatchForUpsert(
      makeUser(),
      existingIndicator,
      ENTITY_TYPE_INDICATOR,
      incomingPatch,
      { confidenceLevelToApply: 50, isConfidenceMatch: false, isConfidenceUpper: false },
    );

    expect(result.x_opencti_score).toBe(existingIndicator.x_opencti_score);
    expect(result.valid_from).toBe(existingIndicator.valid_from);
    expect(result.valid_until).toBe(existingIndicator.valid_until);
    expect(result.revoked).toBe(existingIndicator.revoked);
    expect(result.decay_base_score).toBe(existingIndicator.decay_base_score);
    expect(result.decay_base_score_date).toBe(existingIndicator.decay_base_score_date);
    expect(result.decay_applied_rule).toEqual(existingIndicator.decay_applied_rule);
    expect(result.decay_next_reaction_date).toBe(existingIndicator.decay_next_reaction_date);
    expect(result).not.toHaveProperty('decay_history');
    expect(result.confidence).toBe(50);
  });

  it('should keep incoming indicator lifecycle and metadata fields when confidence is sufficient', () => {
    const existingIndicator = {
      entity_type: ENTITY_TYPE_INDICATOR,
      standard_id: 'indicator--existing',
      confidence: 70,
      x_opencti_score: 70,
      valid_from: '2024-01-01T00:00:00.000Z',
      valid_until: '2024-03-01T00:00:00.000Z',
      revoked: true,
    };
    const incomingPatch = {
      confidence: 80,
      x_opencti_score: 80,
      valid_from: '2025-01-01T00:00:00.000Z',
      valid_until: '2025-04-01T00:00:00.000Z',
      revoked: false,
      decay_base_score: 80,
      decay_base_score_date: '2025-01-01T00:00:00.000Z',
      decay_applied_rule: { decay_rule_id: 'rule-new' },
      decay_history: [{ score: 80, updated_by: 'source-b', updated_at: '2025-01-01T00:00:00.000Z' }],
      decay_next_reaction_date: '2025-01-15T00:00:00.000Z',
    };

    const result = buildUpdatePatchForUpsert(
      makeUser(),
      existingIndicator,
      ENTITY_TYPE_INDICATOR,
      incomingPatch,
      { confidenceLevelToApply: 80, isConfidenceMatch: true, isConfidenceUpper: true },
    );

    expect(result.x_opencti_score).toBe(incomingPatch.x_opencti_score);
    expect(result.valid_from).toBe(incomingPatch.valid_from);
    expect(result.valid_until).toBe(incomingPatch.valid_until);
    expect(result.revoked).toBe(incomingPatch.revoked);
    expect(result.decay_base_score).toBe(incomingPatch.decay_base_score);
    expect(result.decay_base_score_date).toBe(incomingPatch.decay_base_score_date);
    expect(result.decay_applied_rule).toEqual(incomingPatch.decay_applied_rule);
    expect(result.decay_history).toEqual(incomingPatch.decay_history);
    expect(result.decay_next_reaction_date).toBe(incomingPatch.decay_next_reaction_date);
    expect(result.confidence).toBe(80);
  });

  describe('on a synchronized upsert with a lower confidence', () => {
    const synchronizedContext = { ...testContext, synchronizedUpsert: true };
    const existingIndicator = {
      entity_type: ENTITY_TYPE_INDICATOR,
      standard_id: 'indicator--existing',
      confidence: 80,
      x_opencti_score: 80,
    };
    const lowerConfidence = { confidenceLevelToApply: 30, isConfidenceMatch: false, isConfidenceUpper: false };

    it('should keep the existing confidence when the input has no confidence', () => {
      const result = buildUpdatePatchForUpsert(makeUser(), existingIndicator, ENTITY_TYPE_INDICATOR, { x_opencti_main_observable_type: 'IPv4-Addr' }, lowerConfidence);
      expect(result).not.toHaveProperty('confidence');
      const inputs = generateAttributesInputsForUpsert(synchronizedContext, makeUser(), existingIndicator, ENTITY_TYPE_INDICATOR, result, lowerConfidence);
      expect(inputs.find((i) => i.key === 'confidence')).toBeUndefined();
    });

    it('should apply the input confidence when the input has a confidence', () => {
      const result = buildUpdatePatchForUpsert(makeUser(), existingIndicator, ENTITY_TYPE_INDICATOR, { confidence: 20 }, { ...lowerConfidence, confidenceLevelToApply: 20 });
      expect(result.confidence).toBe(20);
      const inputs = generateAttributesInputsForUpsert(synchronizedContext, makeUser(), existingIndicator, ENTITY_TYPE_INDICATOR, result, lowerConfidence);
      expect(inputs.find((i) => i.key === 'confidence')).toEqual({ key: 'confidence', value: [20] });
    });
  });
});

describe('isDateLimitSentinel', () => {
  it('should flag the start sentinel on a start limit date', () => {
    expect(isDateLimitSentinel('first_seen', FROM_START_STR)).toBe(true);
    expect(isDateLimitSentinel('start_time', new Date(0))).toBe(true);
    expect(isDateLimitSentinel('valid_from', FROM_START_STR)).toBe(true);
  });

  it('should flag the end sentinel on an end limit date', () => {
    expect(isDateLimitSentinel('last_seen', UNTIL_END_STR)).toBe(true);
    expect(isDateLimitSentinel('stop_time', new Date(UNTIL_END_STR))).toBe(true);
  });

  it('should not flag a real date, an empty value, a crossed sentinel or another attribute', () => {
    expect(isDateLimitSentinel('first_seen', '2026-10-23T00:00:00.000Z')).toBe(false);
    expect(isDateLimitSentinel('first_seen', null)).toBe(false);
    expect(isDateLimitSentinel('first_seen', UNTIL_END_STR)).toBe(false);
    expect(isDateLimitSentinel('last_seen', FROM_START_STR)).toBe(false);
    expect(isDateLimitSentinel('created', FROM_START_STR)).toBe(false);
  });
});

describe('isStoredLimitDateKeptValid', () => {
  const stored = { valid_from: '2026-08-01T00:00:00.000Z', valid_until: '2026-11-13T00:00:00.000Z' };

  it('should keep the stored end date when it still bounds the period', () => {
    expect(isStoredLimitDateKeptValid('valid_until', stored, { valid_from: '2026-10-01T00:00:00.000Z', valid_until: UNTIL_END_STR })).toBe(true);
    expect(isStoredLimitDateKeptValid('valid_until', stored, { valid_until: UNTIL_END_STR })).toBe(true);
  });

  it('should not keep the stored end date when the new start date is after it (issue #19796)', () => {
    expect(isStoredLimitDateKeptValid('valid_until', stored, { valid_from: '2026-11-18T00:00:00.000Z', valid_until: UNTIL_END_STR })).toBe(false);
  });

  it('should not keep the stored start date when the new end date is before it', () => {
    expect(isStoredLimitDateKeptValid('first_seen', { first_seen: '2026-10-01T00:00:00.000Z' }, { first_seen: FROM_START_STR, last_seen: '2026-09-01T00:00:00.000Z' })).toBe(false);
  });

  it('should keep any stored date without a pair or without a stored value', () => {
    expect(isStoredLimitDateKeptValid('created', stored, {})).toBe(true);
    expect(isStoredLimitDateKeptValid('last_seen', {}, { first_seen: '2026-11-18T00:00:00.000Z', last_seen: UNTIL_END_STR })).toBe(true);
  });
});

describe('mergeUpsertInputs - successive operations on a single value', () => {
  const incident = { entity_type: 'Incident', severity: 'high' };
  const remove = (...value: string[]) => ({ key: 'severity', operation: 'remove', value });
  const replace = (...value: string[]) => ({ key: 'severity', operation: 'replace', value });

  it('clears the value on a remove of another value followed by a remove without value', () => {
    expect(mergeUpsertInputs(incident, {}, [], [remove('low'), remove()]))
      .toEqual([{ key: 'severity', operation: 'replace', value: [] }]);
  });

  it('keeps the value on removes of other values only', () => {
    expect(mergeUpsertInputs(incident, {}, [], [remove('low'), remove('medium')]))
      .toEqual([{ key: 'severity', operation: 'replace', value: ['high'] }]);
  });

  it('removes the value set by a preceding replace', () => {
    expect(mergeUpsertInputs(incident, {}, [], [replace('low'), remove('low')]))
      .toEqual([{ key: 'severity', operation: 'replace', value: [] }]);
  });

  it('keeps the array merge for references that are not single-value attributes', () => {
    const labelled = { entity_type: 'Incident', objectLabel: ['a'] };
    const op = (operation: string, value: string[]) => ({ key: 'objectLabel', operation, value });
    expect(mergeUpsertInputs(labelled, {}, [], [op('add', ['b']), op('add', ['c'])]))
      .toEqual([expect.objectContaining({ key: 'objectLabel', operation: 'add', value: ['a', 'b', 'c'] })]);
  });

  it('leaves a single operation as is, the write applies it', () => {
    expect(mergeUpsertInputs(incident, {}, [], [remove('low')]))
      .toEqual([remove('low')]);
  });
});
