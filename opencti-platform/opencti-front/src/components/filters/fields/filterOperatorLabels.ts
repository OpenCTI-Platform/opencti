// The i18n key of each filter operator: the operator select and every place that names an operator in a sentence
// (the skipped events of a playbook) read the same label, so a user never sees a raw operator code.
export const filterOperatorLabels: Record<string, string> = {
  eq: 'Equals',
  not_eq: 'Not equals',
  nil: 'Empty',
  not_nil: 'Not empty',
  gt: 'Greater than',
  gte: 'Greater than/ Equals',
  lt: 'Lower than',
  lte: 'Lower than/ Equals',
  contains: 'Contains',
  not_contains: 'Not contains',
  starts_with: 'Starts with',
  not_starts_with: 'Not starts with',
  ends_with: 'Ends with',
  not_ends_with: 'Not ends with',
  search: 'Search',
  within: 'Within',
  only_eq_to: 'Only equal to',
  not_only_eq_to: 'Not only equal to',
  has_changed: 'Has changed',
  not_has_changed: 'Has not changed',
};

// The i18n key of an operator, the code itself for an operator without a label.
export const filterOperatorLabel = (operator: string): string => filterOperatorLabels[operator] ?? operator;
