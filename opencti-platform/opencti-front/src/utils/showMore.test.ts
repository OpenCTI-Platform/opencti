import { describe, expect, it } from 'vitest';
import { getNextBatch, getRefetchCount, getShowMoreState } from './showMore';

const FIRST_BATCH = 7;
const NEXT_BATCH = 10;

describe('getShowMoreState', () => {
  it('should display the first batch and count the items left', () => {
    expect(getShowMoreState(7, 7, 340, FIRST_BATCH)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 333 });
  });

  it('should offer nothing when every item fits in the first batch', () => {
    expect(getShowMoreState(7, 5, 5, FIRST_BATCH)).toEqual({ visibleCount: 5, expanded: false, hiddenCount: 0 });
    expect(getShowMoreState(7, 7, 7, FIRST_BATCH)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 0 });
  });

  it('should only display the items loaded while the next batch is loading', () => {
    expect(getShowMoreState(17, 7, 20, FIRST_BATCH)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 13 });
  });

  it('should be expanded once every item is displayed, and count the ones folded away', () => {
    expect(getShowMoreState(27, 20, 20, FIRST_BATCH)).toEqual({ visibleCount: 20, expanded: true, hiddenCount: 20 - FIRST_BATCH });
  });

  it('should fold back to the first batch without losing the items loaded', () => {
    expect(getShowMoreState(7, 20, 20, FIRST_BATCH)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 13 });
  });

  it('should count an item added in this session before the total is refreshed', () => {
    expect(getShowMoreState(8, 8, 7, FIRST_BATCH)).toEqual({ visibleCount: 8, expanded: true, hiddenCount: 1 });
  });

  it('should handle a connection without total', () => {
    expect(getShowMoreState(7, 3, undefined, FIRST_BATCH)).toEqual({ visibleCount: 3, expanded: false, hiddenCount: 0 });
  });
});

describe('getNextBatch', () => {
  it('should fetch the next 10 items when everything loaded is displayed', () => {
    expect(getNextBatch(7, 7, NEXT_BATCH)).toEqual({ shownCount: 17, countToLoad: 10 });
  });

  it('should display the items already loaded again before fetching new ones', () => {
    expect(getNextBatch(7, 27, NEXT_BATCH)).toEqual({ shownCount: 17, countToLoad: 0 });
    expect(getNextBatch(17, 20, NEXT_BATCH)).toEqual({ shownCount: 27, countToLoad: 7 });
  });
});

describe('getRefetchCount', () => {
  it('should refetch the items loaded, at least the first batch', () => {
    expect(getRefetchCount(27, FIRST_BATCH)).toEqual(27);
    expect(getRefetchCount(2, FIRST_BATCH)).toEqual(FIRST_BATCH);
  });
});
