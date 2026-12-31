import { describe, expect, it } from 'vitest';
import { isMatchInPeriod, pirRescanPeriodStart } from '../../../../../src/modules/pir/rescan/pir-rescan-period';
import type { ScanEntityToFlag } from '../../../../../src/modules/pir/rescan/pir-rescan-types';

const START = '2026-01-10T00:00:00.000Z';

/**
 * Build a scanned entity to flag.
 *
 * @param updatedAt The last update of the entity to flag.
 * @returns The entity to flag.
 */
const entityToFlagUpdatedAt = (updatedAt: string): ScanEntityToFlag => ({
  id: 's',
  entityType: 'Malware',
  updatedAt,
});

describe('pirRescanPeriodStart()', () => {
  it('subtracts the rescan days from the creation date', () => {
    expect(pirRescanPeriodStart({ created_at: new Date('2026-12-10T00:00:00.000Z'), pir_rescan_days: 30 })).toBe('2026-11-10T00:00:00.000Z');
  });

  it('accepts an ISO string creation date', () => {
    expect(pirRescanPeriodStart({ created_at: '2026-12-10T12:30:00.500Z', pir_rescan_days: 1 })).toBe('2026-12-09T12:30:00.500Z');
  });

  it('is the creation date for 0 days', () => {
    expect(pirRescanPeriodStart({ created_at: '2026-12-10T00:00:00.000Z', pir_rescan_days: 0 })).toBe('2026-12-10T00:00:00.000Z');
  });
});

describe('isMatchInPeriod()', () => {
  it('is true when an evidence object other than the entity to flag is recent, whatever the entity to flag date', () => {
    const entityToFlag = entityToFlagUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(entityToFlag, [{ elementId: 'r', updatedAt: '2026-01-11T00:00:00.000Z' }], START)).toBe(true);
  });

  it('is true when the entity to flag is its own evidence and is recent', () => {
    const entityToFlag = entityToFlagUpdatedAt('2026-01-12T00:00:00.000Z');
    const evidence = [
      { elementId: 's' },
      { elementId: 'r', updatedAt: '2025-06-01T00:00:00.000Z' },
    ];

    expect(isMatchInPeriod(entityToFlag, evidence, START)).toBe(true);
  });

  it('is false when a recent entity to flag matches only through old evidence', () => {
    const entityToFlag = entityToFlagUpdatedAt('2026-01-12T00:00:00.000Z');
    const evidence = [{ elementId: 'r', updatedAt: '2025-06-01T00:00:00.000Z' }];

    expect(isMatchInPeriod(entityToFlag, evidence, START)).toBe(false);
  });

  it('is false when the entity to flag is its own evidence and is old', () => {
    const entityToFlag = entityToFlagUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(entityToFlag, [{ elementId: 's' }], START)).toBe(false);
  });

  it('never drops a match for a missing evidence date', () => {
    const entityToFlag = entityToFlagUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(entityToFlag, [{ elementId: 'r' }], START)).toBe(true);
  });

  it('counts an evidence date equal to the start date as in the period', () => {
    const entityToFlag = entityToFlagUpdatedAt('2025-06-01T00:00:00.000Z');

    expect(isMatchInPeriod(entityToFlag, [{ elementId: 'r', updatedAt: START }], START)).toBe(true);
  });
});
