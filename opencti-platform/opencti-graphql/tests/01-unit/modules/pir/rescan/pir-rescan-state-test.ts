import { describe, expect, it } from 'vitest';
import { newPirRescanState, parsePirRescanState, serializePirRescanState } from '../../../../../src/modules/pir/rescan/pir-rescan-state';
import type { BasicStoreEntityPir } from '../../../../../src/modules/pir/pir-types';

/**
 * Build a stored PIR carrying a serialized rescan state, or none.
 *
 * @param pirRescan The serialized state.
 * @returns A stored PIR, as far as the state is concerned.
 */
const pirWithRescan = (pirRescan?: string) => ({ pir_rescan: pirRescan }) as unknown as BasicStoreEntityPir;

describe('newPirRescanState()', () => {
  it('builds a pending state with empty counters', () => {
    const now = new Date('2026-12-10T08:00:00.000Z');
    const state = newPirRescanState('2026-11-10T00:00:00.000Z', now);

    expect(state.status).toBe('pending');
    expect(state).not.toHaveProperty('reason');
    expect(state.period_start).toBe('2026-11-10T00:00:00.000Z');
    expect(state.requested_at).toBe('2026-12-10T08:00:00.000Z');
    expect(state.started_at).toBeNull();
    expect(state.ended_at).toBeNull();
    expect([state.step, state.step_count]).toEqual([0, 0]);
    expect(state.after).toBeNull();
    expect([state.checked, state.flagged, state.unflagged, state.refreshed, state.unchanged, state.out_of_period, state.failures]).toEqual([0, 0, 0, 0, 0, 0, 0]);
    expect(state.retry_at).toBeNull();
    expect(state.error).toBeNull();
  });

  it('defaults the request date to now', () => {
    const state = newPirRescanState('2026-11-10T00:00:00.000Z');

    expect(new Date(state.requested_at).getTime()).toBeGreaterThan(Date.now() - 60_000);
  });
});

describe('parsePirRescanState()', () => {
  it('round-trips a serialized state', () => {
    const state = {
      ...newPirRescanState('2026-11-10T00:00:00.000Z'),
      status: 'running' as const,
      step: 2,
      after: 'cursor',
      checked: 12,
    };

    expect(parsePirRescanState(pirWithRescan(serializePirRescanState(state)))).toEqual(state);
  });

  it('is null for a PIR without a rescan', () => {
    expect(parsePirRescanState(pirWithRescan())).toBeNull();
  });

  it('is null for a stored state that is not valid JSON', () => {
    expect(parsePirRescanState(pirWithRescan('{not json'))).toBeNull();
  });

  it('is null for a stored state that is not an object with a status', () => {
    ['null', '5', '"pending"', '[]', '{}', '{"status":1}'].forEach((stored) => {
      expect(parsePirRescanState(pirWithRescan(stored)), stored).toBeNull();
    });
  });

  it('is null for a stored state whose status is not a known value', () => {
    const unknownStatus = {
      ...newPirRescanState('2026-11-10T00:00:00.000Z'),
      status: 'cancelled',
    };

    expect(parsePirRescanState(pirWithRescan(JSON.stringify(unknownStatus)))).toBeNull();
  });
});
