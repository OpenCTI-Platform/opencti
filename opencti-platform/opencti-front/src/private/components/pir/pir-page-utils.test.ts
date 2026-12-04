import { describe, expect, it } from 'vitest';
import { isPirCheckActive, pirCheckBannerText, pirExplanationLines, pirHistoryEntry, signedPoints } from './pir-page-utils';

const t = (text: string, options?: { values: Record<string, string | number> }) => Object.entries(options?.values ?? {})
  .reduce((acc, [key, value]) => acc.replace(`{${key}}`, String(value)), text);
const formatDate = (date: string) => `<${date}>`;

describe('PIR page utils', () => {
  describe('isPirCheckActive()', () => {
    it('is active while the check is pending or running only', () => {
      expect(isPirCheckActive('pending')).toBe(true);
      expect(isPirCheckActive('running')).toBe(true);
      expect(isPirCheckActive('completed')).toBe(false);
      expect(isPirCheckActive('cancelled')).toBe(false);
      expect(isPirCheckActive('failed')).toBe(false);
      expect(isPirCheckActive(null)).toBe(false);
      expect(isPirCheckActive(undefined)).toBe(false);
    });
  });

  describe('pirCheckBannerText()', () => {
    it('tells the look-back period and when the check started', () => {
      const rescan = { status: 'running', started_at: '2026-12-04T10:00:00Z', requested_at: '2026-12-04T09:59:00Z' };
      expect(pirCheckBannerText(rescan, 30, t, formatDate)).toBe('Checking the last 30 days for matches. Started <2026-12-04T10:00:00Z>.');
    });
    it('uses the request time while the check is pending', () => {
      const rescan = { status: 'pending', started_at: null, requested_at: '2026-12-04T09:59:00Z' };
      expect(pirCheckBannerText(rescan, 7, t, formatDate)).toBe('Checking the last 7 days for matches. Started <2026-12-04T09:59:00Z>.');
    });
    it('leaves the period out for a look-back of 0 days', () => {
      const rescan = { status: 'pending', started_at: null, requested_at: '2026-12-04T09:59:00Z' };
      expect(pirCheckBannerText(rescan, 0, t, formatDate)).toBe('Checking for matches. Started <2026-12-04T09:59:00Z>.');
    });
    it('shows nothing once the check is over or without a check', () => {
      expect(pirCheckBannerText({ status: 'completed', started_at: null, requested_at: 'x' }, 30, t, formatDate)).toBeNull();
      expect(pirCheckBannerText(null, 30, t, formatDate)).toBeNull();
    });
  });

  describe('signedPoints()', () => {
    it('signs the points with a plus or a minus sign', () => {
      expect(signedPoints(20)).toBe('+20');
      expect(signedPoints(-60)).toBe('−60');
      expect(signedPoints(0)).toBe('0');
    });
  });

  describe('pirExplanationLines()', () => {
    const criteria = [
      { id: 'c1', name: 'Targets energy', weight: 1, scoring_rules: [{ id: 'r1', points: 20 }, { id: 'r2', points: -60 }] },
      { id: 'c2', name: 'Uses ransomware', weight: 3, scoring_rules: [] },
    ];
    it('names the matched criteria with their weight and the scoring rules that applied', () => {
      const lines = pirExplanationLines([
        { criterion: { id: 'c1' }, scoring_rule_ids: ['r2'] },
        { criterion: { id: 'c2' }, scoring_rule_ids: [] },
      ], criteria);
      expect(lines).toEqual([
        { id: 'c1', name: 'Targets energy', weight: 1, scoringRules: [{ id: 'r2', points: -60 }] },
        { id: 'c2', name: 'Uses ransomware', weight: 3, scoringRules: [] },
      ]);
    });
    it('skips a criterion or a scoring rule removed since the match', () => {
      const lines = pirExplanationLines([
        { criterion: { id: 'gone' }, scoring_rule_ids: [] },
        { criterion: { id: 'c1' }, scoring_rule_ids: ['r1', 'deleted'] },
      ], criteria);
      expect(lines).toEqual([{ id: 'c1', name: 'Targets energy', weight: 1, scoringRules: [{ id: 'r1', points: 20 }] }]);
    });
    it('reads an explanation without scoring rules', () => {
      expect(pirExplanationLines([{ criterion: { id: 'c2' } }], criteria)).toEqual([
        { id: 'c2', name: 'Uses ransomware', weight: 3, scoringRules: [] },
      ]);
    });
  });

  describe('pirHistoryEntry()', () => {
    it('reads an edit of the PIR with the labels of its changed fields', () => {
      expect(pirHistoryEntry({ pir_changed_fields: ['name', 'pir_rescan_days', 'pir_criteria', 'description'] })).toEqual({
        kind: 'edit',
        fields: ['Name', 'Look-back period', 'Criteria', 'Description'],
      });
    });
    it('reads the end of a check with the removed entities', () => {
      expect(pirHistoryEntry({ pir_removed_count: 2, pir_removed_ids: ['a', 'b'] })).toEqual({ kind: 'check', count: 2, ids: ['a', 'b'] });
      expect(pirHistoryEntry({ pir_removed_count: 0, pir_removed_ids: null })).toEqual({ kind: 'check', count: 0, ids: [] });
    });
    it('reads any other entry as none of these', () => {
      expect(pirHistoryEntry({ pir_changed_fields: null, pir_removed_count: null })).toBeNull();
      expect(pirHistoryEntry({ pir_changed_fields: [] })).toBeNull();
      expect(pirHistoryEntry(null)).toBeNull();
    });
  });
});
