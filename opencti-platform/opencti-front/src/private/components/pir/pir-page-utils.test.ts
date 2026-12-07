import { describe, expect, it } from 'vitest';
import { isPirCheckActive, pirApplicableCriteriaCount, pirCheckBannerText, pirExplanationLines, pirHistoryEntry, pirRecheckAlertText, signedPoints } from './pir-page-utils';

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
    it('says the last day for a look-back of 1 day', () => {
      const rescan = { status: 'running', started_at: '2026-12-04T10:00:00Z', requested_at: null };
      expect(pirCheckBannerText(rescan, 1, t, formatDate)).toBe('Checking the last day for matches. Started <2026-12-04T10:00:00Z>.');
    });
    it('shows nothing once the check is over or without a check', () => {
      expect(pirCheckBannerText({ status: 'completed', started_at: null, requested_at: 'x' }, 30, t, formatDate)).toBeNull();
      expect(pirCheckBannerText(null, 30, t, formatDate)).toBeNull();
    });
  });

  describe('pirRecheckAlertText()', () => {
    it('tells the look-back period an edit checks again', () => {
      expect(pirRecheckAlertText(30, t)).toBe('Saving will look back over the last 30 days to find matches, and remove matches that no longer apply.');
      expect(pirRecheckAlertText(1, t)).toBe('Saving will look back over the last day to find matches, and remove matches that no longer apply.');
      expect(pirRecheckAlertText(0, t)).toBe('Saving will check for matches from now on, and remove matches that no longer apply.');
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
      { id: 'c1', name: 'Targets energy', weight: 1, rules: [{ name: 'Targets energy' }], scoring_rules: [{ id: 'r1', points: 20 }, { id: 'r2', points: -60 }] },
      { id: 'c2', name: 'Uses ransomware', weight: 3, rules: [], scoring_rules: [] },
    ];
    it('names the matched criteria with their weight and the scoring rules that applied', () => {
      const lines = pirExplanationLines([
        { criterion: { id: 'c1' }, scoring_rule_ids: ['r2'] },
        { criterion: { id: 'c2' }, scoring_rule_ids: [] },
      ], criteria);
      expect(lines).toEqual([
        { id: 'c1', name: 'Targets energy', weight: 1, rules: [], scoringRules: [{ id: 'r2', points: -60 }] },
        { id: 'c2', name: 'Uses ransomware', weight: 3, rules: [], scoringRules: [] },
      ]);
    });
    it('skips a criterion or a scoring rule removed since the match', () => {
      const lines = pirExplanationLines([
        { criterion: { id: 'gone' }, scoring_rule_ids: [] },
        { criterion: { id: 'c1' }, scoring_rule_ids: ['r1', 'deleted'] },
      ], criteria);
      expect(lines).toEqual([{ id: 'c1', name: 'Targets energy', weight: 1, rules: [], scoringRules: [{ id: 'r1', points: 20 }] }]);
    });
    it('lists every rule of a matched group, unnamed ones by position', () => {
      const group = { id: 'g1', name: 'Banking trojans', weight: 100, rules: [{ name: 'Trojan or spyware' }, { name: null }, { name: ' ' }], scoring_rules: [] };
      expect(pirExplanationLines([{ criterion: { id: 'g1' }, scoring_rule_ids: [] }], [group])).toEqual([
        { id: 'g1', name: 'Banking trojans', weight: 100, rules: ['Trojan or spyware', 'Rule 2', 'Rule 3'], scoringRules: [] },
      ]);
    });
    it('reads an explanation without scoring rules', () => {
      expect(pirExplanationLines([{ criterion: { id: 'c2' } }], criteria)).toEqual([
        { id: 'c2', name: 'Uses ransomware', weight: 3, rules: [], scoringRules: [] },
      ]);
    });
  });

  describe('pirApplicableCriteriaCount()', () => {
    it('counts the criteria flagging the entity type, all types when none is set', () => {
      const criteria = [{ subject_types: ['Malware'] }, { subject_types: ['Intrusion-Set', 'Malware'] }, { subject_types: ['Campaign'] }, { subject_types: [] }];
      expect(pirApplicableCriteriaCount(criteria, 'Malware')).toBe(3);
      expect(pirApplicableCriteriaCount(criteria, 'Campaign')).toBe(2);
      expect(pirApplicableCriteriaCount(criteria, 'Report')).toBe(1);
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
