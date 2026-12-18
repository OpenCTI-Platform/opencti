import React from 'react';
import { AccountBalanceOutlined, BarChartOutlined, CenterFocusStrongOutlined, DateRangeOutlined, FilterAltOffOutlined, FilterListOutlined, HubOutlined } from '@mui/icons-material';
import type { ToolbarAction } from '../../../../../components/graph/ToolbarShell';
import { countTimeRangeFilters, type GraphTimeRange } from '../../../../../components/graph/utils/graphTimeRange';
import { useFormatter } from '../../../../../components/i18n';
import { hasActiveMatrixFilters, type InvestigationMatrixFilters, type MatrixFilterOptions, matrixFiltersInterval, type MatrixRelationshipType } from './matrixFilters';
import type { MatrixToolbarGroup } from './InvestigationMatrixToolbar';
import MatrixLinkedEntityPanel from './MatrixLinkedEntityPanel';
import MatrixFrequencyPanel from './MatrixFrequencyPanel';

const ICON = { fontSize: 'medium' } as const;

const toggle = <T extends string>(list: T[], item: T): T[] => {
  return list.includes(item) ? list.filter((value) => value !== item) : [...list, item];
};

/**
 * The filters of the matrix toolbar. Those the graph also has keep its ids, priorities and icons; the linked entity
 * and frequency filters are the matrix's own. All act on the matrix filters of the investigation, never on the graph state.
 */
export const useInvestigationMatrixFilterActions = ({
  options,
  timeRange,
  frequency,
  filters,
  onChange,
  onClear,
  timeRangeOpen,
  onToggleTimeRange,
}: {
  options: MatrixFilterOptions;
  /** The full range the time range panel draws, computed once by the matrix for the panel and the badge. */
  timeRange: GraphTimeRange;
  /** The minimum frequency applied, within [1, max], and the highest score left by the other filters in the kill chain shown. */
  frequency: { value: number; max: number };
  filters: InvestigationMatrixFilters;
  onChange: (change: Partial<InvestigationMatrixFilters>) => void;
  onClear: () => void;
  timeRangeOpen: boolean;
  onToggleTimeRange: () => void;
}): ToolbarAction<MatrixToolbarGroup>[] => {
  const { t_i18n } = useFormatter();
  const { entityTypes, relationshipTypes, markings, authors, linkedEntities } = options;
  const { disabledEntityTypes, disabledRelationshipTypes, disabledMarkings, disabledCreators, linkedEntityIds } = filters;
  // Every scoring link lists its type, and at least "None" as marking and as author: without any link,
  // the type, linked entity, marking, author and time range filters have nothing to act on, for one same reason.
  const noLinkReason = entityTypes.length === 0 ? t_i18n('No attack pattern is linked to an entity in this investigation') : undefined;
  // With every score at 1 at most, a minimum has nothing to hide.
  const noFrequencyReason = frequency.max <= 1 ? t_i18n('No technique is linked to more than one entity') : undefined;

  const typeOptions = [
    ...entityTypes.map((type) => ({
      key: `entity:${type}`,
      label: t_i18n(`entity_${type}`),
      section: t_i18n('Entities'),
      selected: !disabledEntityTypes.includes(type),
    })),
    ...relationshipTypes.map((type) => ({
      key: `relationship:${type}`,
      label: t_i18n(`relationship_${type}`),
      section: t_i18n('Relationships'),
      selected: !disabledRelationshipTypes.includes(type),
    })),
  ];
  // The badges count what is filtered out among what the investigation holds: a stored id of a marking
  // or a type no longer in it filters nothing, nor does a stored minimum frequency applied as 1.
  // "Clear all filters" still follows every stored filter.
  const unselectedCount = (items: { selected: boolean }[]) => items.filter(({ selected }) => !selected).length;
  const markingOptions = markings.map(({ id, definition }) => ({ key: id, label: definition, selected: !disabledMarkings.includes(id) }));
  const authorOptions = authors.map(({ id, name }) => ({ key: id, label: name, selected: !disabledCreators.includes(id) }));
  const pickedLinkedEntities = linkedEntities.filter(({ id }) => linkedEntityIds.includes(id)).length;

  return [
    {
      id: 'filter-types',
      group: 'filters',
      priority: 85,
      label: t_i18n('Filter by type'),
      description: t_i18n('Choose which linked entity types and relationship types (uses, indicates, contains) count towards the heatmap.'),
      icon: <FilterListOutlined {...ICON} />,
      badge: unselectedCount(typeOptions),
      disabledReason: noLinkReason,
      options: {
        multiple: true,
        items: typeOptions,
        onSelect: (key) => {
          const separator = key.indexOf(':');
          const [kind, type] = [key.slice(0, separator), key.slice(separator + 1)];
          if (kind === 'relationship') onChange({ disabledRelationshipTypes: toggle(disabledRelationshipTypes, type as MatrixRelationshipType) });
          else onChange({ disabledEntityTypes: toggle(disabledEntityTypes, type) });
        },
      },
    },
    {
      id: 'filter-linked-entities',
      group: 'filters',
      priority: 80,
      label: t_i18n('Filter by linked entity'),
      description: t_i18n('Count only the threat actors, intrusion sets, reports and other entities you pick. With none picked, all of them count.'),
      icon: <HubOutlined {...ICON} />,
      badge: pickedLinkedEntities,
      disabledReason: noLinkReason,
      panel: () => (
        <MatrixLinkedEntityPanel
          options={linkedEntities}
          selectedIds={linkedEntityIds}
          onChange={(ids) => onChange({ linkedEntityIds: ids })}
        />
      ),
    },
    {
      id: 'filter-frequency',
      group: 'filters',
      priority: 75,
      label: t_i18n('Filter by frequency'),
      description: t_i18n('Hide the techniques linked to fewer entities than the minimum you set, counted after the other filters.'),
      icon: <BarChartOutlined {...ICON} />,
      badge: frequency.value > 1 ? 1 : 0,
      disabledReason: noLinkReason ?? noFrequencyReason,
      panel: () => (
        <MatrixFrequencyPanel
          value={frequency.value}
          max={frequency.max}
          // A minimum of 1 hides nothing: stored as no minimum, it neither counts as a filter nor needs clearing.
          onChange={(value) => onChange({ minFrequency: value > 1 ? value : undefined })}
        />
      ),
    },
    {
      id: 'time-range',
      group: 'filters',
      priority: 70,
      label: t_i18n('Time range'),
      description: t_i18n('Count only the relationships dated within the range you set.'),
      icon: <DateRangeOutlined {...ICON} />,
      pressed: timeRangeOpen,
      badge: countTimeRangeFilters(timeRange.interval, matrixFiltersInterval(filters)),
      disabledReason: noLinkReason,
      onSelect: onToggleTimeRange,
    },
    {
      id: 'filter-markings',
      group: 'filters',
      priority: 45,
      label: t_i18n('Filter by marking'),
      description: t_i18n('Count only the data with the markings you keep.'),
      icon: <CenterFocusStrongOutlined {...ICON} />,
      badge: unselectedCount(markingOptions),
      disabledReason: noLinkReason,
      options: {
        multiple: true,
        items: markingOptions,
        onSelect: (id) => onChange({ disabledMarkings: toggle(disabledMarkings, id) }),
      },
    },
    {
      id: 'filter-authors',
      group: 'filters',
      priority: 45,
      label: t_i18n('Filter by author'),
      description: t_i18n('Count only the data from the authors you keep.'),
      icon: <AccountBalanceOutlined {...ICON} />,
      badge: unselectedCount(authorOptions),
      disabledReason: noLinkReason,
      options: {
        multiple: true,
        items: authorOptions,
        onSelect: (id) => onChange({ disabledCreators: toggle(disabledCreators, id) }),
      },
    },
    {
      id: 'clear-filters',
      group: 'filters',
      priority: 60,
      label: t_i18n('Clear all filters'),
      description: t_i18n('Remove every filter set on the Matrix view and show the whole matrix again.'),
      icon: <FilterAltOffOutlined {...ICON} />,
      disabledReason: hasActiveMatrixFilters(filters) ? undefined : t_i18n('No filter is active'),
      onSelect: onClear,
    },
  ];
};
