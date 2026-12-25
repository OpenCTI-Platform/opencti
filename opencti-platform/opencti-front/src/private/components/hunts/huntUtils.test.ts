import { describe, expect, it } from 'vitest';
import {
  canCancelHunt,
  canJudgeHuntItem,
  huntCoverageOf,
  huntItemVerdictOf,
  huntOutcomeCounts,
  huntOutcomeExplanations,
  huntRefusalOf,
  huntUnsupportedKinds,
  huntDayKey,
  huntDurationMs,
  huntDurationParts,
  huntOutcomeSeverity,
  huntRelativeDayLabel,
  huntResultOf,
  huntStatusRank,
  huntStatusSeverity,
  shortenValue,
} from './huntUtils';

describe('huntUtils', () => {
  it('should tell a failed search apart from a completed one', () => {
    expect(huntStatusSeverity('completed')).toBe('low');
    expect(huntStatusSeverity('partial')).toBe('high');
    expect(huntStatusSeverity('failed')).toBe('critical');
    expect(huntStatusSeverity('running')).toBe('info');
  });

  it('should cut a long value in the middle', () => {
    const hash = 'a7f2c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78528b91';
    expect(shortenValue(hash, 11)).toBe('a7f2c…28b91');
    expect(shortenValue('1.2.3.4')).toBe('1.2.3.4');
  });

  it('should give the duration of a completed hunt only', () => {
    expect(huntDurationMs('2026-12-10T10:00:00Z', '2026-12-10T10:00:42Z')).toBe(42000);
    expect(huntDurationMs('2026-12-10T10:00:00Z', null)).toBeNull();
    expect(huntDurationParts(70)).toEqual({ amount: 70, unit: 'ms' });
    expect(huntDurationParts(4321)).toEqual({ amount: 4.3, unit: 's' });
    expect(huntDurationParts(42000)).toEqual({ amount: 42, unit: 's' });
    expect(huntDurationParts(300000)).toEqual({ amount: 5, unit: 'min' });
  });

  it('should keep red for failures, not for values that were seen', () => {
    expect(huntOutcomeSeverity('seen')).toBe('medium');
    expect(huntOutcomeSeverity('failed')).toBe('critical');
    expect(huntOutcomeSeverity('not_seen')).toBe('neutral');
    expect(huntOutcomeSeverity('not_searched')).toBe('neutral');
    expect(huntOutcomeSeverity('incomplete')).toBe('high');
  });

  it('should group hunts by local day, naming today and yesterday', () => {
    const now = new Date(2026, 11, 10, 9, 0);
    expect(huntDayKey(new Date(2026, 11, 10, 23, 59))).toBe('2026-12-10');
    expect(huntRelativeDayLabel(new Date(2026, 11, 10, 1, 0), now)).toBe('Today');
    expect(huntRelativeDayLabel(new Date(2026, 11, 9, 23, 0), now)).toBe('Yesterday');
    expect(huntRelativeDayLabel(new Date(2026, 11, 1, 12, 0), now)).toBeNull();
  });
});

describe('huntResultOf', () => {
  it('should never read a failed or running hunt as a negative result', () => {
    expect(huntResultOf('running', 0)).toBe('pending');
    expect(huntResultOf('failed', 0)).toBe('no_result');
    expect(huntResultOf('partial', 2)).toBe('seen');
    expect(huntResultOf('partial', 0)).toBe('nothing_seen');
    expect(huntResultOf('completed', null)).toBe('nothing_seen');
    expect(huntResultOf('to_approve', 0)).toBe('pending');
    expect(huntResultOf('cancelled', 0)).toBe('no_result');
    expect(huntResultOf('cancelled', 1)).toBe('seen');
  });
});

describe('huntStatusRank', () => {
  it('should put what still needs the analyst first', () => {
    const sorted = (['completed', 'partial', 'running', 'to_approve', 'failed'] as const).slice().sort((a, b) => huntStatusRank(a) - huntStatusRank(b));
    expect(sorted).toEqual(['to_approve', 'running', 'failed', 'partial', 'completed']);
  });
});

describe('huntCoverageOf', () => {
  it('should count an incomplete search apart from a done one', () => {
    const items = [
      { searches: [{ status: 'searched' }, { status: 'incomplete' }] },
      { searches: [{ status: 'limit_reached' }, { status: 'unsupported' }] },
      { searches: [{ status: 'failed' }] },
    ];
    expect(huntCoverageOf(items)).toEqual({ requested: 5, searched: 1, incomplete: 2, unsupported: 1, failed: 1 });
  });
});

describe('canCancelHunt', () => {
  it('should allow to cancel only a run that is not over', () => {
    expect(['preparing', 'to_approve', 'running'].every((status) => canCancelHunt(status as 'running'))).toBe(true);
    expect(['completed', 'partial', 'failed', 'cancelled'].some((status) => canCancelHunt(status as 'completed'))).toBe(false);
  });
});

describe('verdict rules', () => {
  it('should judge only what was seen', () => {
    expect(canJudgeHuntItem('seen')).toBe(true);
    expect((['not_seen', 'incomplete', 'not_searched', 'failed', 'pending'] as const).some(canJudgeHuntItem)).toBe(false);
  });

  it('should never read what was not seen as benign', () => {
    expect(huntItemVerdictOf('not_seen', 'benign')).toBe('inconclusive');
    expect(huntItemVerdictOf('failed', null)).toBe('inconclusive');
    expect(huntItemVerdictOf('seen', null)).toBe('to_review');
    expect(huntItemVerdictOf('seen', 'benign')).toBe('benign');
    expect(huntItemVerdictOf('pending', null)).toBeNull();
  });
});

describe('huntOutcomeExplanations', () => {
  const search = (status: string) => ({ source_id: 's1', source_name: 'Falcon', status });

  it('should name the retention of the platform when it is the cause', () => {
    const item = { type: 'value', outcome: 'incomplete' as const, searches: [search('incomplete')] };
    const [, reason] = huntOutcomeExplanations(item, [{ source_id: 's1', retention_days: 7, retention_warning: true }]);
    expect(reason.values).toEqual({ source: 'Falcon', days: 7 });
  });

  it('should tell a missing answer and a reached limit apart', () => {
    const item = { type: 'value', outcome: 'incomplete' as const, searches: [search('incomplete'), search('limit_reached')] };
    expect(huntOutcomeExplanations(item, []).map(({ label }) => label)).toEqual([
      'Not everything could be searched: whether it is present is unknown.',
      '{source} gave no answer for this item.',
      '{source}: the search did not read everything.',
    ]);
  });

  it('should count each outcome on its own', () => {
    expect(huntOutcomeCounts([{ outcome: 'not_seen' }, { outcome: 'not_searched' }, { outcome: 'not_seen' }])).toEqual([
      { outcome: 'not_seen', count: 2 },
      { outcome: 'not_searched', count: 1 },
    ]);
  });
});

describe('huntUnsupportedKinds', () => {
  it('should list the kinds and languages no chosen platform supports', () => {
    const sources = [{ supported_kinds: ['ipv4'], supported_languages: ['sigma'] }];
    expect(huntUnsupportedKinds(['ipv4', 'url'], ['sigma', 'kql', 'kql'], sources)).toEqual({ kinds: ['url'], languages: ['kql'] });
  });
});

describe('huntRefusalOf', () => {
  it('should read the message and the retry time of a refusal', () => {
    const error = { res: { errors: [{ message: 'Too many hunts', extensions: { data: { retry_at: '2026-12-25T00:00:00Z' } } }] } };
    expect(huntRefusalOf(error)).toEqual({ message: 'Too many hunts', retryAt: '2026-12-25T00:00:00Z' });
    expect(huntRefusalOf(new Error('Network'))).toEqual({ message: 'Network', retryAt: null });
  });
});
