import { describe, expect, it } from 'vitest';
import { isLabelMergeSelectionSize, isLabelMergeWarningNeeded } from './labelMergeDrawer.utils';

describe('label merge selection', () => {
  it.each([
    [0, false],
    [1, false],
    [2, true],
    [5, true],
    [6, false],
  ])('accepts %i selected labels: %s', (count, expected) => {
    expect(isLabelMergeSelectionSize(count)).toBe(expected);
  });
});

describe('label merge warning', () => {
  it('does not warn at 10,000 re-labelled entities', () => {
    expect(isLabelMergeWarningNeeded(10000)).toBe(false);
  });

  it('warns above 10,000 re-labelled entities', () => {
    expect(isLabelMergeWarningNeeded(10001)).toBe(true);
  });
});
