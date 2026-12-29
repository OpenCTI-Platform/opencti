import Box from '@mui/material/Box';
import { ChipOwnProps } from '@mui/material/Chip';
import { Stack } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../common/tooltip/TooltipTrigger';
import React, { Fragment, FunctionComponent, PropsWithChildren, Ref, useState } from 'react';
import { FiltersRestrictions, getFilterDefinitionFromFilterKeysMap, isFilterEditable, NO_VALUES_FILTER_OPERATORS } from '../../utils/filters/filtersUtils';
import type { WidgetHost } from '../../utils/widget/widget';
import { Filter, FilterGroup, handleFilterHelpers } from '../../utils/filters/filtersHelpers-types';
import { FilterIconButtonVariant } from '../FilterIconButtonContainer';
import FilterIconButtonGlobalMode from '../FilterIconButtonGlobalMode';
import { useFormatter } from '../i18n';
import FilterValues from './FilterValues';
import FilterChip from './FilterChip';
import { getChipStyles } from './filterChipStyles';
import FilterKeyLabel from './FilterKeyLabel';
import { FilterRepresentative } from './FiltersModel';
import FilterGroupChipButton from './group/FilterGroupChipButton';
import FilterGroupSummaryButton from './FilterGroupSummaryButton';
import { FilterDefinition } from '../../utils/hooks/useAuth';

/**
 * Geometry of the line itself. A read-only line (no helpers, no remove handler) is rendered
 * inside another layout — e.g. an entity overview — so it claims no margin and no wrapping.
 */
const getLineStyle = ({
  isReadWriteFilter,
  hasSavedFilters,
}: {
  isReadWriteFilter: boolean;
  hasSavedFilters?: boolean;
}) => {
  if (!isReadWriteFilter) {
    return {
      margin: '0 0 0 0',
      display: 'flex',
      // Hug the chips (background must not span the whole row), but never exceed the parent.
      width: 'fit-content',
      maxWidth: '100%',
      flexWrap: 'nowrap',
      gap: 1,
      overflow: 'hidden',
      backgroundColor: 'none',
      borderRadius: '0px',
    };
  }
  return {
    margin: '0 0 0 0',
    display: 'flex',
    width: 'fit-content',
    maxWidth: '100%',
    flexWrap: 'wrap',
    gap: 1,
    overflow: 'hidden',
    backgroundColor: hasSavedFilters ? 'rgba(37, 150, 190, 0.3)' : 'transparent',
    borderRadius: hasSavedFilters ? '4px' : '0px',
  };
};

export interface FilterChipLineProps {
  displayedFilters: Filter[];
  displayedFilterGroups: FilterGroup[];
  globalMode: string;
  /**
   * On a read-only line, show the "Click to display filters" action instead of the
   * clickable group chip. See `FilterIconButtonSharedProps.showGroupsSummaryButtonOnReadOnly`.
   * No-op on a read-write line (the group chip always stays clickable there).
   */
  showGroupsSummaryButtonOnReadOnly?: boolean;
  filterKeysMap: Map<string, FilterDefinition>;
  filtersRepresentativesMap: Map<string, FilterRepresentative>;
  variant?: FilterIconButtonVariant;
  chipColor?: ChipOwnProps['color'];
  disabledPossible?: boolean;
  redirection?: boolean;
  filtersRestrictions?: FiltersRestrictions;
  entityTypes?: string[];
  host?: WidgetHost;
  hasSavedFilters?: boolean;
  helpers?: handleFilterHelpers;
  handleRemoveFilter?: (key: string, op?: string) => void;
  handleSwitchGlobalMode?: () => void;
  handleSwitchLocalMode?: (filter: Filter) => void;
  /** Group whose nested panel is currently open, highlighted in the line. */
  openedGroupId?: string;
  onToggleGroup: (groupId?: string) => void;
  registerChipRef: (groupId: string, node: HTMLSpanElement | null) => void;
  onChipClick: (event: React.MouseEvent<HTMLButtonElement>, filterId?: string) => void;
  /** Anchor of the value popover, set on the chip of the last added filter. */
  latestFilterChipRef: Ref<HTMLDivElement>;
  lineRef: Ref<HTMLDivElement>;
}

/**
 * Renders the horizontal line of filter chips: one chip per nested filter group, one per
 * filter, separated by the global mode (AND/OR) switch.
 *
 * Pure rendering: anchoring and open/close state live in `useFilterPopoverAnchor`, so this
 * component can be reasoned about (and snapshot) without any positioning concern. Children
 * are rendered at the end of the line, which is where the value popover anchors.
 */
const FilterChipLine: FunctionComponent<PropsWithChildren<FilterChipLineProps>> = ({
  displayedFilters,
  displayedFilterGroups,
  globalMode,
  showGroupsSummaryButtonOnReadOnly,
  filterKeysMap,
  filtersRepresentativesMap,
  variant,
  chipColor,
  disabledPossible,
  redirection,
  filtersRestrictions,
  entityTypes,
  host,
  hasSavedFilters,
  helpers,
  handleRemoveFilter,
  handleSwitchGlobalMode,
  handleSwitchLocalMode,
  openedGroupId,
  onToggleGroup,
  registerChipRef,
  onChipClick,
  latestFilterChipRef,
  lineRef,
  children,
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme();
  const [hoveredFilterId, setHoveredFilterId] = useState<string | undefined>(undefined);

  const isReadWriteFilter = !!(helpers || handleRemoveFilter);
  const { filterStyle, operatorStyle } = getChipStyles(theme, variant);
  const lineStyle = getLineStyle({ isReadWriteFilter, hasSavedFilters });
  // The summary button lists every filter of the group (top-level ones included): only when it
  // is displayed does it replace the chips. Without nested groups the chips stay the display.
  const isGroupsSummaryDisplayed = !isReadWriteFilter && !!showGroupsSummaryButtonOnReadOnly && displayedFilterGroups.length > 0;

  const manageRemoveFilter = (
    currentFilterId: string | undefined,
    filterKey: string,
    filterOperator: string,
  ) => {
    if (helpers && currentFilterId) {
      helpers?.handleRemoveFilterById(currentFilterId);
    } else if (handleRemoveFilter) {
      handleRemoveFilter(filterKey, filterOperator ?? undefined);
    }
  };

  const globalModeSeparator = (
    <Box
      sx={{
        padding: variant === 'small' ? '0 4px' : '0',
        display: 'flex',
      }}
    >
      <FilterIconButtonGlobalMode
        operatorStyle={operatorStyle}
        isOperatorClickable={isReadWriteFilter}
        globalMode={globalMode}
        handleSwitchGlobalMode={() => {
          if (helpers?.handleSwitchGlobalMode) {
            helpers.handleSwitchGlobalMode();
          } else if (handleSwitchGlobalMode) {
            handleSwitchGlobalMode();
          }
        }}
      />
    </Box>
  );

  return (
    <Box sx={lineStyle} ref={lineRef}>
      {!isGroupsSummaryDisplayed
        ? displayedFilterGroups.map((group, index) => (
            <Fragment key={group.id ?? `filter-group-${index}`}>
              <FilterGroupChipButton
                ref={(node) => {
                  registerChipRef(group.id ?? '', node);
                }}
                filterGroup={group}
                isOpen={Boolean(group.id) && openedGroupId === group.id}
                chipColor={chipColor}
                style={filterStyle}
                onClick={() => onToggleGroup(group.id)}
              />
              {(index < displayedFilterGroups.length - 1 || displayedFilters.length > 0) && globalModeSeparator}
            </Fragment>
          ))
        : (
            <Box sx={{ padding: '0 4px' }}>
              <FilterGroupSummaryButton
                filterObj={{ mode: globalMode, filters: displayedFilters, filterGroups: displayedFilterGroups }}
                filtersRepresentativesMap={filtersRepresentativesMap}
                filterStyle={filterStyle}
                buttonLabel={t_i18n('Click to display filters')}
                dialogTitle={t_i18n('Filters')}
              />
            </Box>
          )}
      {!isGroupsSummaryDisplayed && displayedFilters.map((currentFilter, index) => {
        const filterKey = currentFilter.key;
        const filterLabel = t_i18n(getFilterDefinitionFromFilterKeysMap(filterKey, filterKeysMap)?.label ?? filterKey);
        const filterOperator = currentFilter.operator ?? 'eq';
        const filterValues = currentFilter.values;
        const keyLabel = <FilterKeyLabel filter={currentFilter} filterKeysMap={filterKeysMap} />;
        const isNotLastFilter = index < displayedFilters.length - 1;

        const chipVariant = currentFilter.values.length === 0 && !NO_VALUES_FILTER_OPERATORS.includes(filterOperator ?? 'eq')
          ? 'outlined'
          : 'filled';
        // darken the bg color when filled (quickfix for 'warning' and 'success' chipColor unreadable with regardingOf filter)
        const darkenChipBackground = (chipColor === 'warning' || chipColor === 'success') && chipVariant === 'filled';
        const authorizeFilterRemoving = !(filtersRestrictions?.preventRemoveFor?.includes(filterKey))
          && isFilterEditable(filtersRestrictions, filterKey, filterValues);
        const tooltipContent = filterKey === 'regardingOf' || filterKey === 'dynamicRegardingOf'
          ? undefined
          : (
              // As inline content the key, the values and the operator sat on three different baselines.
              <Box
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '4px',
                }}
              >
                <FilterValues
                  label={keyLabel}
                  tooltip={true}
                  currentFilter={currentFilter}
                  handleSwitchLocalMode={handleSwitchLocalMode}
                  filtersRepresentativesMap={filtersRepresentativesMap}
                  redirection={redirection}
                  entityTypes={entityTypes}
                  filtersRestrictions={filtersRestrictions}
                  host={host}
                />
              </Box>
            );
        const chip = (
          <Box
            sx={{
              padding: '0',
              display: 'flex',
            }}
          >
            <FilterChip
              color={chipColor}
              ref={
                helpers?.getLatestAddFilterId() === currentFilter.id
                  ? latestFilterChipRef
                  : null
              }
              variant={chipVariant}
              darkenBackground={darkenChipBackground}
              style={filterStyle}
              disabled={disabledPossible ? displayedFilters.length === 1 : undefined}
              label={filterLabel}
              onDelete={
                (isReadWriteFilter && authorizeFilterRemoving)
                  ? () => manageRemoveFilter(
                      currentFilter.id,
                      filterKey,
                      filterOperator,
                    )
                  : undefined
              }
            >
              <Stack
                direction="row"
                sx={{
                  alignItems: 'center',
                  gap: 0.5,
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                }}
              >
                <FilterValues
                  label={keyLabel}
                  tooltip={false}
                  currentFilter={currentFilter}
                  handleSwitchLocalMode={helpers?.handleSwitchLocalMode ?? handleSwitchLocalMode}
                  filtersRepresentativesMap={filtersRepresentativesMap}
                  redirection={redirection}
                  onClickLabel={(event) => onChipClick(event, currentFilter?.id)}
                  isReadWriteFilter={isReadWriteFilter}
                  chipColor={chipColor}
                  entityTypes={entityTypes}
                  filtersRestrictions={filtersRestrictions}
                  host={host}
                />
              </Stack>
            </FilterChip>
          </Box>
        );
        const chipKey = currentFilter.id ?? `filter-${index}`;
        return (
          <Fragment key={chipKey}>
            {tooltipContent
              ? (
                  <Tooltip open={hoveredFilterId === chipKey}>
                    <TooltipTrigger asChild>
                      <span
                        onMouseEnter={() => setHoveredFilterId(chipKey)}
                        onMouseLeave={() => setHoveredFilterId(undefined)}
                      >
                        {chip}
                      </span>
                    </TooltipTrigger>
                    <TooltipContent>{tooltipContent}</TooltipContent>
                  </Tooltip>
                )
              : chip}
            {isNotLastFilter && globalModeSeparator}
          </Fragment>
        );
      })}
      {children}
    </Box>
  );
};

export default FilterChipLine;
