// A label merge takes 2 to 5 labels; a merge that re-labels more entities than this threshold asks for a confirmation warning.
export const LABEL_MERGE_MIN_LABELS = 2;
export const LABEL_MERGE_MAX_LABELS = 5;
export const LABEL_MERGE_WARNING_THRESHOLD = 10000;

export const isLabelMergeSelectionSize = (count: number): boolean => count >= LABEL_MERGE_MIN_LABELS && count <= LABEL_MERGE_MAX_LABELS;

export const isLabelMergeWarningNeeded = (relabelledCount: number): boolean => relabelledCount > LABEL_MERGE_WARNING_THRESHOLD;
