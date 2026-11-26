import { describe, expect, it } from 'vitest';
import { isMatchInPeriod } from '../../../../../src/modules/pir/rescan/pir-rescan-period';
import type { ScanSubject } from '../../../../../src/modules/pir/rescan/pir-rescan-types';

const START = '2026-01-10T00:00:00.000Z';

/**
 * Build a scanned subject.
 *
 * @param updatedAt The last update of the subject.
 * @returns The subject.
 */
const subjectUpdatedAt = (updatedAt: string): ScanSubject => ({
  id: 's',
  entityType: 'Malware',
  updatedAt,
});

describe('isMatchInPeriod()', () => {
  it('is always true without a start date', () => {
    const subject = subjectUpdatedAt('2020-01-01T00:00:00.000Z');

    expect(isMatchInPeriod(subject, [{ elementId: 's' }], null)).toBe(true);
    expect(isMatchInPeriod(subject, [{ elementId: 'r', updatedAt: '2020-01-01T00:00:00.000Z' }], null)).toBe(true);
  });

  it('is true when an evidence object other than the subject is recent, whatever the subject date', () => {
    const subject = subjectUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(subject, [{ elementId: 'r', updatedAt: '2026-01-11T00:00:00.000Z' }], START)).toBe(true);
  });

  it('is true when the subject is its own evidence and is recent', () => {
    const subject = subjectUpdatedAt('2026-01-12T00:00:00.000Z');
    const evidence = [
      { elementId: 's' },
      { elementId: 'r', updatedAt: '2025-06-01T00:00:00.000Z' },
    ];

    expect(isMatchInPeriod(subject, evidence, START)).toBe(true);
  });

  it('is false when a recent subject matches only through old evidence', () => {
    const subject = subjectUpdatedAt('2026-01-12T00:00:00.000Z');
    const evidence = [{ elementId: 'r', updatedAt: '2025-06-01T00:00:00.000Z' }];

    expect(isMatchInPeriod(subject, evidence, START)).toBe(false);
  });

  it('is false when the subject is its own evidence and is old', () => {
    const subject = subjectUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(subject, [{ elementId: 's' }], START)).toBe(false);
  });

  it('never drops a match for a missing evidence date', () => {
    const subject = subjectUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(subject, [{ elementId: 'r' }], START)).toBe(true);
  });

  it('counts an evidence date equal to the start date as in the period', () => {
    const subject = subjectUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(subject, [{ elementId: 'r', updatedAt: START }], START)).toBe(true);
  });
});
