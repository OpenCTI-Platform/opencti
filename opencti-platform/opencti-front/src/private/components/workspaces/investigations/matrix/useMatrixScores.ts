import { useMemo } from 'react';
import { useFormatter } from '../../../../../components/i18n';
import { scoreLinks, type ScoringLink } from './ttpAnalyser';
import type { TechniqueUsage } from './matrixTypes';
import { computeHeatScale } from './heatScale';
import { buildCellDecorations, type MatrixTechniqueNode } from './buildCellDecorations';
import { getHiddenByFilters, type InvestigationAttackPattern } from './investigationMatrixUtils';
import { applyFrequencyFilter, clampFrequency, filterScoringLinks, hasActiveMatrixFilters, type InvestigationMatrixFilters } from './matrixFilters';

interface MatrixScoresInput {
  /** Every scoring link of the investigation; the filters are applied here. */
  links: ScoringLink[];
  filters: InvestigationMatrixFilters;
  attackPatterns: InvestigationAttackPattern[];
  /** The techniques of the kill chain shown: the heat scale comes from them only. */
  techniqueIds: Set<string>;
  techniques: MatrixTechniqueNode[];
  heatmapSelected: boolean;
}

const NO_HIDDEN_IDS: ReadonlySet<string> = new Set();

const highestScore = (usage: Map<string, TechniqueUsage>) => {
  let max = 0;
  usage.forEach(({ score }) => {
    if (score > max) max = score;
  });
  return max;
};

/**
 * The scores of the matrix: links kept by the filters, scored, cut at the minimum frequency, put on the heat scale of the kill chain shown,
 * and turned into cell decorations. Also tells the toolbar whether the heatmap can be turned on, and which attack patterns the filters hide.
 */
const useMatrixScores = ({ links, filters, attackPatterns, techniqueIds, techniques, heatmapSelected }: MatrixScoresInput) => {
  const { t_i18n } = useFormatter();
  const isEmpty = attackPatterns.length === 0;

  const keptLinks = useMemo(() => filterScoringLinks(links, filters), [links, filters]);
  const keptUsage = useMemo(() => scoreLinks(keptLinks), [keptLinks]);
  // The usage before the filters: the same map when they drop no link.
  const unfilteredUsage = useMemo(() => (keptLinks === links ? keptUsage : scoreLinks(links)), [links, keptLinks, keptUsage]);
  // The minimum frequency is counted after the other filters. Stored above the highest score they leave,
  // it applies as that score: the techniques linked to the most entities always stay.
  const frequencyMax = useMemo(() => highestScore(keptUsage), [keptUsage]);
  const minFrequency = clampFrequency(filters.minFrequency, frequencyMax);
  const usage = useMemo(() => applyFrequencyFilter(keptUsage, minFrequency), [keptUsage, minFrequency]);

  // An attack pattern linked to an entity before the filters and not after them is hidden: not highlighted, counted in the note.
  // One with no link at all is never hidden.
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

  const heatScale = useMemo(() => computeHeatScale(usage, techniqueIds), [usage, techniqueIds]);
  const hasScores = !isEmpty && heatScale.max > 0;

  // The filters are blamed only when clearing them would bring scores back in this kill chain: not when only
  // stale ids are stored, nor when the kill chain itself has no score.
  const hasUnfilteredScores = useMemo(() => {
    if (isEmpty || hasScores || !hasActiveMatrixFilters(filters)) return false;
    return computeHeatScale(unfilteredUsage, techniqueIds).max > 0;
  }, [isEmpty, hasScores, filters, unfilteredUsage, techniqueIds]);
  const heatmapDisabledReason = hasUnfilteredScores
    ? t_i18n('No attack pattern is left linked to an entity with these filters')
    : undefined;

  // A kill chain without scores turns the heatmap off without forgetting the user's choice.
  const heatmapOn = heatmapSelected && hasScores;
  // A hidden attack pattern is decorated as one outside the investigation.
  const investigationIds = useMemo(() => new Set(shownAttackPatterns.map(({ id }) => id)), [shownAttackPatterns]);
  // Without any score, cells render exactly as in US.1: no decoration at all.
  const cellDecorations = useMemo(
    () => (hasScores
      ? buildCellDecorations({ usage, scale: heatScale, techniques, investigationIds, heatmapOn, t: t_i18n })
      : undefined),
    // Not on the translate function, which is a new one on each render.
    [hasScores, usage, heatScale, techniques, investigationIds, heatmapOn],
  );

  return {
    hasScores,
    heatmapOn,
    heatMax: heatScale.max,
    heatmapDisabledReason,
    cellDecorations,
    frequencyMax,
    appliedMinFrequency: minFrequency,
    hiddenIds,
    shownAttackPatterns,
    hiddenByFilters,
  };
};

export default useMatrixScores;
