// "Show more" of the external references panels (entity, relationship and sighting overviews):
// the first references come with the page, the next ones are loaded by batch with the cursor of the last one loaded.
export const EXTERNAL_REFERENCES_FIRST_BATCH = 7;
export const EXTERNAL_REFERENCES_NEXT_BATCH = 10;

// Sizes of the batches of a panel: the first one, then the one loaded by each "Show more"
export interface ShowMoreBatches {
  first: number;
  next: number;
}

export const EXTERNAL_REFERENCES_BATCHES: ShowMoreBatches = {
  first: EXTERNAL_REFERENCES_FIRST_BATCH,
  next: EXTERNAL_REFERENCES_NEXT_BATCH,
};

export interface ExternalReferencesShowMoreState {
  // How many references the panel displays
  visibleCount: number;
  // Everything is displayed: the button offers to fold back to the first batch
  expanded: boolean;
  // Count given to ShowMoreButton: the references left to display, or, once expanded, the ones it folds away
  hiddenCount: number;
}

/**
 * What the panel displays and what its button says.
 * @param shownCount how many references the user asked to see
 * @param loadedCount how many references are loaded in the connection
 * @param globalCount total of the references of the entity, from the connection pageInfo
 * @param firstBatch size of the first batch, the one "Show less" folds back to
 */
export const getExternalReferencesShowMoreState = (
  shownCount: number,
  loadedCount: number,
  globalCount: number | null | undefined,
  firstBatch = EXTERNAL_REFERENCES_FIRST_BATCH,
): ExternalReferencesShowMoreState => {
  // A reference added in this session is counted even if the total was not refreshed yet
  const total = Math.max(globalCount ?? 0, loadedCount);
  const visibleCount = Math.min(shownCount, loadedCount);
  const remaining = total - visibleCount;
  const expanded = remaining === 0 && total > firstBatch;
  return {
    visibleCount,
    expanded,
    hiddenCount: expanded ? total - firstBatch : remaining,
  };
};

/**
 * The next batch asked by "Show more": references already loaded are displayed again first,
 * only the missing ones are fetched.
 */
export const getExternalReferencesNextBatch = (shownCount: number, loadedCount: number, nextBatch = EXTERNAL_REFERENCES_NEXT_BATCH) => {
  const nextShownCount = shownCount + nextBatch;
  return {
    shownCount: nextShownCount,
    countToLoad: Math.max(nextShownCount - loadedCount, 0),
  };
};

/**
 * How many references to refetch after a change (file upload or deletion, polling):
 * the ones loaded, so that the panel keeps what the user already sees.
 */
export const getExternalReferencesRefetchCount = (
  loadedCount: number,
  firstBatch = EXTERNAL_REFERENCES_FIRST_BATCH,
) => Math.max(loadedCount, firstBatch);
