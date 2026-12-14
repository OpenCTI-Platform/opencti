import React, { useMemo, useState } from 'react';
import { useIntl } from 'react-intl';
import GraphToolbarTimeRange from '../../../../../components/graph/components/GraphToolbarTimeRange';
import { computeTimeRangeInterval, computeTimeRangeValues, countTimeRangeFilters, type GraphTimeRange } from '../../../../../components/graph/utils/graphTimeRange';
import { useFormatter } from '../../../../../components/i18n';
import type { ScoringLink } from './ttpAnalyser';
import { getMatrixFilterOptions, type InvestigationMatrixFilters, matrixFiltersInterval } from './matrixFilters';
import { useInvestigationMatrixFilterActions } from './useInvestigationMatrixFilterActions';

interface MatrixFilterControlsInput {
  links: ScoringLink[];
  filters: InvestigationMatrixFilters;
  onFiltersChange: (change: Partial<InvestigationMatrixFilters>) => void;
  onFiltersClear: () => void;
  /** The minimum frequency the matrix applies, within [1, max], and that max: the highest score left by the other filters in the kill chain shown. */
  frequency: { value: number; max: number };
}

/**
 * The filters of the matrix toolbar: their actions, and the time range panel the toolbar draws under its row
 * while the time range is open.
 */
const useMatrixFilterControls = ({ links, filters, onFiltersChange, onFiltersClear, frequency }: MatrixFilterControlsInput) => {
  const { t_i18n } = useFormatter();
  const { locale } = useIntl();
  const [timeRangeOpen, setTimeRangeOpen] = useState(false);
  // On the language, not on the translate function, which is a new one on each render: the options follow a language switch only.
  const options = useMemo(
    () => getMatrixFilterOptions(links, t_i18n('None'), (type) => t_i18n(`entity_${type}`)),
    [links, locale],
  );
  // Computed once for the panel and the badge: without any dated link, the range is set from now.
  const timeRange = useMemo<GraphTimeRange>(() => {
    const interval = computeTimeRangeInterval(options.datedLinks);
    return { interval, values: computeTimeRangeValues(interval, options.datedLinks) };
  }, [options]);

  // Without any scoring link the time range is disabled: a panel left open would show a one-day slider.
  const showTimeRange = timeRangeOpen && links.length > 0;

  const actions = useInvestigationMatrixFilterActions({
    options,
    timeRange,
    frequency,
    filters,
    onChange: onFiltersChange,
    onClear: onFiltersClear,
    timeRangeOpen: showTimeRange,
    onToggleTimeRange: () => setTimeRangeOpen((open) => !open),
  });

  // The whole range is stored as no range at all, so that it neither counts as a filter nor needs clearing.
  // The slider snaps its ends to its 30-minute steps when it mounts and reports them: an end snapped off
  // the full range is still the whole range, and an unchanged range is not written again.
  const handleTimeRangeChange = (interval: [Date, Date]) => {
    const next: [string, string] | undefined = countTimeRangeFilters(timeRange.interval, interval) === 0
      ? undefined
      : [interval[0].toISOString(), interval[1].toISOString()];
    const current = filters.timeRange;
    if (next?.[0] === current?.[0] && next?.[1] === current?.[1]) return;
    onFiltersChange({ timeRange: next });
  };

  // Only mounted while shown, as in the graph: its handles would stay reachable from the keyboard.
  const timeRangePanel = showTimeRange ? (
    <GraphToolbarTimeRange
      timeRange={timeRange}
      selectedInterval={matrixFiltersInterval(filters)}
      onChange={handleTimeRangeChange}
    />
  ) : null;

  return { actions, timeRangeOpen: showTimeRange, timeRangePanel };
};

export default useMatrixFilterControls;
