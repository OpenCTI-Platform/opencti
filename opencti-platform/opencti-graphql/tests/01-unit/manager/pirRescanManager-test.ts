import { describe, expect, it } from 'vitest';
import { nextRetryAt, selectScansToStart } from '../../../src/manager/pirRescanManager';
import { newPirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-state';
import type { PirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-types';

const NOW = new Date('2026-12-10T12:00:00.000Z');

/**
 * Build the state of a scan requested at a given time.
 *
 * @param requestedAt When the scan was requested (ISO date).
 * @param changes The fields that differ from a pending state.
 * @returns The state.
 */
const stateOf = (requestedAt: string, changes: Partial<PirRescanState> = {}): PirRescanState => ({
  ...newPirRescanState('2026-11-10T00:00:00.000Z', new Date(requestedAt)),
  ...changes,
});

describe('selectScansToStart()', () => {
  const pirs = [
    {
      id: 'failed-due-late',
      state: stateOf('2026-12-01T00:00:00.000Z', {
        status: 'failed',
        retry_at: '2026-12-10T11:50:00.000Z',
      }),
    },
    {
      id: 'pending-late',
      state: stateOf('2026-12-10T10:00:00.000Z'),
    },
    {
      id: 'failed-not-due',
      state: stateOf('2026-12-01T00:00:00.000Z', {
        status: 'failed',
        retry_at: '2026-12-10T12:10:00.000Z',
      }),
    },
    {
      id: 'completed',
      state: stateOf('2026-12-01T00:00:00.000Z', { status: 'completed' }),
    },
    {
      id: 'running-early',
      state: stateOf('2026-12-10T08:00:00.000Z', { status: 'running' }),
    },
    {
      id: 'failed-due-early',
      state: stateOf('2026-12-02T00:00:00.000Z', {
        status: 'failed',
        retry_at: '2026-12-10T11:00:00.000Z',
      }),
    },
    {
      id: 'pending-early',
      state: stateOf('2026-12-10T09:00:00.000Z'),
    },
  ];

  it('orders pending and running scans by request, then the due failed ones by retry date', () => {
    expect(selectScansToStart(pirs, new Set(), 10, NOW)).toEqual([
      'running-early',
      'pending-early',
      'pending-late',
      'failed-due-early',
      'failed-due-late',
    ]);
  });

  it('skips the failed scans not due yet and the completed ones', () => {
    const selected = selectScansToStart(pirs, new Set(), 10, NOW);

    expect(selected).not.toContain('failed-not-due');
    expect(selected).not.toContain('completed');
  });

  it('never selects a scan already running', () => {
    expect(selectScansToStart(pirs, new Set(['running-early', 'failed-due-early']), 10, NOW)).toEqual([
      'pending-early',
      'pending-late',
      'failed-due-late',
    ]);
  });

  it('fills the free slots only, pending scans before the failed ones', () => {
    expect(selectScansToStart(pirs, new Set(), 3, NOW)).toEqual([
      'running-early',
      'pending-early',
      'pending-late',
    ]);
    expect(selectScansToStart(pirs, new Set(), 0, NOW)).toEqual([]);
  });
});

describe('nextRetryAt()', () => {
  it('waits 10 minutes after the first failure, doubling each time up to 1 hour', () => {
    const delays = [1, 2, 3, 4, 5].map((failures) => (new Date(nextRetryAt(failures, NOW)).getTime() - NOW.getTime()) / 60_000);

    expect(delays).toEqual([10, 20, 40, 60, 60]);
  });
});
