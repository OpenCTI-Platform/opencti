import { afterEach, describe, expect, it } from 'vitest';
import { claimElement, clearClaims, releaseClaims } from '../../../src/database/sequencer/sequencer-apply-claims';
import { refusalReason } from '../../../src/database/sequencer/sequencer-apply-levels';
import { SequencerRefChangeInBatchError, SEQUENCER_CONCURRENT_APPLY_KEY } from '../../../src/config/errors';

describe('elements claimed by the running applies of a batch (task 0050)', () => {
  afterEach(() => clearClaims());

  it('should give an element to the first apply, again to the same one, and refuse another until released', () => {
    const [first, second] = [[], []];
    expect(claimElement(first, 'x')).toBe(true);
    expect(claimElement(first, 'x')).toBe(true);
    expect(claimElement(second, 'x')).toBe(false);
    expect(claimElement(second, 'y')).toBe(true);
    releaseClaims(first);
    expect(claimElement(second, 'x')).toBe(true);
    // releasing an apply frees its own elements only
    releaseClaims(first);
    expect(claimElement(first, 'x')).toBe(false);
    expect(claimElement(first, 'y')).toBe(false);
  });

  it('should free everything at a batch start', () => {
    const [first, second] = [[], []];
    claimElement(first, 'x');
    clearClaims();
    expect(claimElement(second, 'x')).toBe(true);
  });

  it('should name the refusal', () => {
    expect(refusalReason(SequencerRefChangeInBatchError({ id: 'x', key: SEQUENCER_CONCURRENT_APPLY_KEY }))).toBe('concurrent_apply');
  });
});
