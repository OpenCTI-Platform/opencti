import { useMemo } from 'react';
import type { TechniqueUsage } from './matrixTypes';
import { getHiddenByFilters, type InvestigationAttackPattern } from './investigationMatrixUtils';

interface HiddenByFiltersInput {
  attackPatterns: InvestigationAttackPattern[];
  /** The usage before any filter. */
  unfilteredUsage: Map<string, TechniqueUsage>;
  /** The usage after every filter, the minimum frequency included. */
  usage: Map<string, TechniqueUsage>;
  /** The techniques of the kill chain shown. */
  techniqueIds: Set<string>;
}

const NO_HIDDEN_IDS: ReadonlySet<string> = new Set();

/**
 * The attack patterns the filters hide. One linked to an entity before the filters and not after them is hidden:
 * not highlighted, counted in the note. One with no link at all is never hidden.
 */
const useHiddenByFilters = ({ attackPatterns, unfilteredUsage, usage, techniqueIds }: HiddenByFiltersInput) => {
  const hiddenIds = useMemo<ReadonlySet<string>>(() => {
    if (usage === unfilteredUsage) return NO_HIDDEN_IDS;
    return new Set(getHiddenByFilters(attackPatterns, unfilteredUsage, usage).map(({ id }) => id));
  }, [attackPatterns, unfilteredUsage, usage]);
  const shownAttackPatterns = useMemo(
    () => (hiddenIds.size === 0 ? attackPatterns : attackPatterns.filter(({ id }) => !hiddenIds.has(id))),
    [attackPatterns, hiddenIds],
  );
  // The hidden ones outside the kill chain are already counted as such in the note.
  const hiddenByFilters = useMemo(() => [...hiddenIds].filter((id) => techniqueIds.has(id)).length, [hiddenIds, techniqueIds]);
  return { shownAttackPatterns, hiddenByFilters };
};

export default useHiddenByFilters;
