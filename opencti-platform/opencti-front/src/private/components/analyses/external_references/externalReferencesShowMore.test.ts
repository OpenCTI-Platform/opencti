import { describe, expect, it } from 'vitest';
import {
  EXTERNAL_REFERENCES_FIRST_BATCH,
  getExternalReferencesNextBatch,
  getExternalReferencesRefetchCount,
  getExternalReferencesShowMoreState,
} from './externalReferencesShowMore';

describe('getExternalReferencesShowMoreState', () => {
  it('should display the first batch and count the references left', () => {
    expect(getExternalReferencesShowMoreState(7, 7, 340)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 333 });
  });

  it('should offer nothing when every reference fits in the first batch', () => {
    expect(getExternalReferencesShowMoreState(7, 5, 5)).toEqual({ visibleCount: 5, expanded: false, hiddenCount: 0 });
    expect(getExternalReferencesShowMoreState(7, 7, 7)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 0 });
  });

  it('should only display the references loaded while the next batch is loading', () => {
    expect(getExternalReferencesShowMoreState(17, 7, 20)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 13 });
  });

  it('should be expanded once every reference is displayed, and count the ones folded away', () => {
    expect(getExternalReferencesShowMoreState(27, 20, 20)).toEqual({ visibleCount: 20, expanded: true, hiddenCount: 20 - EXTERNAL_REFERENCES_FIRST_BATCH });
  });

  it('should fold back to the first batch without losing the references loaded', () => {
    expect(getExternalReferencesShowMoreState(7, 20, 20)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 13 });
  });

  it('should count a reference added in this session before the total is refreshed', () => {
    expect(getExternalReferencesShowMoreState(8, 8, 7)).toEqual({ visibleCount: 8, expanded: true, hiddenCount: 1 });
  });

  it('should handle a connection without total', () => {
    expect(getExternalReferencesShowMoreState(7, 3, undefined)).toEqual({ visibleCount: 3, expanded: false, hiddenCount: 0 });
  });
});

describe('getExternalReferencesNextBatch', () => {
  it('should fetch the next 10 references when everything loaded is displayed', () => {
    expect(getExternalReferencesNextBatch(7, 7)).toEqual({ shownCount: 17, countToLoad: 10 });
  });

  it('should display the references already loaded again before fetching new ones', () => {
    expect(getExternalReferencesNextBatch(7, 27)).toEqual({ shownCount: 17, countToLoad: 0 });
    expect(getExternalReferencesNextBatch(17, 20)).toEqual({ shownCount: 27, countToLoad: 7 });
  });
});

describe('getExternalReferencesRefetchCount', () => {
  it('should refetch the references loaded, at least the first batch', () => {
    expect(getExternalReferencesRefetchCount(27)).toEqual(27);
    expect(getExternalReferencesRefetchCount(2)).toEqual(EXTERNAL_REFERENCES_FIRST_BATCH);
  });
});
