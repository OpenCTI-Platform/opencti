import { describe, expect, it } from 'vitest';
import {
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
  });
});

describe('huntStatusRank', () => {
  it('should put what still needs the analyst first', () => {
    const sorted = (['completed', 'partial', 'running', 'failed'] as const).slice().sort((a, b) => huntStatusRank(a) - huntStatusRank(b));
    expect(sorted).toEqual(['running', 'failed', 'partial', 'completed']);
  });
});
