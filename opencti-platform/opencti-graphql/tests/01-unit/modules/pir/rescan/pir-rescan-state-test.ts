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
    const state = newPirRescanState('2026-01-10T00:00:00.000Z');

    expect(state.status).toBe('pending');
    expect(state.start_date).toBe('2026-01-10T00:00:00.000Z');
    expect(new Date(state.requested_at).getTime()).toBeGreaterThan(Date.now() - 60_000);
    expect(state.started_at).toBeNull();
    expect(state.ended_at).toBeNull();
    expect(state.step).toBe(0);
    expect(state.after).toBeNull();
    expect([state.expected, state.processed, state.flagged, state.decisions, state.published, state.unchanged, state.out_of_period]).toEqual([0, 0, 0, 0, 0, 0, 0]);
    expect(state.error).toBeNull();
  });

  it('keeps a null start date', () => {
    expect(newPirRescanState(null).start_date).toBeNull();
  });
});

describe('parsePirRescanState()', () => {
  it('round-trips a serialized state', () => {
    const state = {
      ...newPirRescanState('2026-01-10T00:00:00.000Z'),
      status: 'running' as const,
      step: 2,
      after: 'cursor',
      processed: 12,
    };

    expect(parsePirRescanState(pirWithRescan(serializePirRescanState(state)))).toEqual(state);
  });

  it('defaults published to 0 for a state saved without it', () => {
    const { published, ...legacy } = newPirRescanState(null);

    expect(published).toBe(0);
    expect(JSON.stringify(legacy)).not.toContain('published');
    expect(parsePirRescanState(pirWithRescan(JSON.stringify(legacy)))?.published).toBe(0);
  });

  it('defaults decisions to 0 for a state saved without it', () => {
    const { decisions, ...legacy } = newPirRescanState(null);

    expect(decisions).toBe(0);
    expect(JSON.stringify(legacy)).not.toContain('decisions');
    expect(parsePirRescanState(pirWithRescan(JSON.stringify(legacy)))?.decisions).toBe(0);
  });

  it('keeps the decisions counter of a stored state', () => {
    const state = {
      ...newPirRescanState(null),
      decisions: 9,
    };

    expect(parsePirRescanState(pirWithRescan(serializePirRescanState(state)))?.decisions).toBe(9);
  });

  it('keeps the published counter of a stored state', () => {
    const state = {
      ...newPirRescanState(null),
      published: 7,
    };

    expect(parsePirRescanState(pirWithRescan(serializePirRescanState(state)))?.published).toBe(7);
  });

  it('is null for a PIR without a rescan', () => {
    expect(parsePirRescanState(pirWithRescan())).toBeNull();
  });
});
