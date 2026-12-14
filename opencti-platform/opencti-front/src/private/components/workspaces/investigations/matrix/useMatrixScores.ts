import { useMemo } from 'react';
import { useFormatter } from '../../../../../components/i18n';
import { scoreLinks, type ScoringLink } from './ttpAnalyser';
import { computeHeatScale } from './heatScale';
import { buildCellDecorations, type MatrixTechniqueNode } from './buildCellDecorations';
import type { InvestigationAttackPattern } from './investigationMatrixUtils';
import { applyFrequencyFilter, clampFrequency, filterScoringLinks, hasActiveMatrixFilters, type InvestigationMatrixFilters } from './matrixFilters';
import useHiddenByFilters from './useHiddenByFilters';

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

/**
 * The scores of the matrix: links kept by the filters, scored, cut at the minimum frequency, put on the heat scale of the kill chain shown,
 * and turned into cell decorations. Also tells the toolbar whether the heatmap can be turned on, and which attack patterns the filters hide.
 */
const useMatrixScores = ({ links, filters, attackPatterns, techniqueIds, techniques, heatmapSelected }: MatrixScoresInput) => {
  const { t_i18n } = useFormatter();
  const isEmpty = attackPatterns.length === 0;

  // The usage before the filters, scored once per investigation load.
  const unfilteredUsage = useMemo(() => scoreLinks(links), [links]);
  // Filtered on every filter but the minimum frequency, which applies after scoring: moving the slider neither
  // filters nor scores the links again. The compiler asks for any new filter field here, optional ones too.
  const { disabledEntityTypes, disabledRelationshipTypes, disabledMarkings, disabledCreators, linkedEntityIds, timeRange } = filters;
  const keptLinks = useMemo(
    () => filterScoringLinks(links, {
      disabledEntityTypes,
      disabledRelationshipTypes,
      disabledMarkings,
      disabledCreators,
      linkedEntityIds,
      timeRange,
    } satisfies Record<Exclude<keyof InvestigationMatrixFilters, 'minFrequency'>, unknown>),
    [links, disabledEntityTypes, disabledRelationshipTypes, disabledMarkings, disabledCreators, linkedEntityIds, timeRange],
  );
  // The same map when the filters drop no link.
  const keptUsage = useMemo(() => (keptLinks === links ? unfilteredUsage : scoreLinks(keptLinks)), [links, keptLinks, unfilteredUsage]);
  // The minimum frequency is counted after the other filters. Its maximum is the highest score they leave in the kill chain
  // shown, as for the heat scale. Stored above it, it applies as that score: the techniques linked to the most entities always stay.
  const frequencyMax = useMemo(() => computeHeatScale(keptUsage, techniqueIds).max, [keptUsage, techniqueIds]);
  const minFrequency = clampFrequency(filters.minFrequency, frequencyMax);
  const usage = useMemo(() => applyFrequencyFilter(keptUsage, minFrequency), [keptUsage, minFrequency]);

  const { shownAttackPatterns, hiddenByFilters } = useHiddenByFilters({ attackPatterns, unfilteredUsage, usage, techniqueIds });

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
  // With the heatmap on, an attack pattern linked to no entity is drawn as one outside the investigation (PO, chunk 3).
  // It is not hidden by a filter: the note does not count it.
  const highlightedAttackPatterns = useMemo(
    () => (heatmapOn ? shownAttackPatterns.filter(({ id }) => usage.has(id)) : shownAttackPatterns),
    [heatmapOn, shownAttackPatterns, usage],
  );
  // A hidden attack pattern is decorated as one outside the investigation.
  const investigationIds = useMemo(() => new Set(highlightedAttackPatterns.map(({ id }) => id)), [highlightedAttackPatterns]);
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
    shownAttackPatterns: highlightedAttackPatterns,
    hiddenByFilters,
  };
};

export default useMatrixScores;
