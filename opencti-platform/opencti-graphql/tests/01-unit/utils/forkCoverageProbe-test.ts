import { describe, expect, it } from 'vitest';
import { coveredProbe } from '../../../src/utils/forkCoverageProbe';

describe('Fork coverage probe', () => {
  it('doubles the value', () => {
    expect(coveredProbe(2)).toBe(4);
  });
});
