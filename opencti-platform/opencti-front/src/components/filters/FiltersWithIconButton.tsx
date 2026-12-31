import React, { FunctionComponent } from 'react';
import Box from '@mui/material/Box';
import { SxProps, Theme, useTheme } from '@mui/material/styles';
import Filters from '@components/common/lists/Filters';
import FilterIconButton from '../FilterIconButton';
import type { WidgetHost } from '../../utils/widget/widget';
import { FilterSearchContext, getStixFiltersDisplayedKeys } from '../../utils/filters/filtersUtils';
import type { FilterGroup, handleFilterHelpers } from '../../utils/filters/filtersHelpers-types';

interface FiltersWithIconButtonProps {
  filters?: FilterGroup | null;
  helpers: handleFilterHelpers;
  /** The keys of the "Add filter" menu, also offered by the panel of a filter group opened from the chips. */
  availableFilterKeys: string[];
  /** Keeps a stored filter on a custom field deleted since displayed, so that it can be removed on its own. */
  keepDeletedCustomFieldFilters?: boolean;
  searchContext?: FilterSearchContext;
  /** The entity types whose filter keys the chips describe. */
  entityTypes?: string[];
  availableEntityTypes?: string[];
  redirection?: boolean;
  host?: WidgetHost;
  disabled?: boolean;
  disabledTooltip?: string;
  disableAddFilterGroup?: boolean;
  /** Allows groups from the menu, but no group inside a group. */
  disableNestedFilterGroup?: boolean;
  expandAddFilter?: boolean;
  /** Merged over the default style of the row holding the "Add filter" menu. */
  sx?: SxProps<Theme>;
}

/**
 * The "Add filter" menu and, under it, the chips of the filters it edits, on a single list of keys:
 * declared once, the keys of the menu cannot diverge from the ones offered inside a filter group.
 */
const FiltersWithIconButton: FunctionComponent<FiltersWithIconButtonProps> = ({
  filters,
  helpers,
  availableFilterKeys,
  keepDeletedCustomFieldFilters = false,
  searchContext,
  entityTypes,
  availableEntityTypes,
  redirection = false,
  host,
  disabled,
  disabledTooltip,
  disableAddFilterGroup,
  disableNestedFilterGroup,
  expandAddFilter,
  sx,
}) => {
  const theme = useTheme();
  const rowSx: SxProps<Theme> = {
    display: 'flex',
    alignItems: 'center',
    gap: theme.spacing(1),
    marginBottom: theme.spacing(1),
  };
  return (
    <>
      <Box sx={[rowSx, ...(Array.isArray(sx) ? sx : [sx])]}>
        <Filters
          availableFilterKeys={availableFilterKeys}
          availableEntityTypes={availableEntityTypes}
          helpers={helpers}
          searchContext={searchContext}
          disabled={disabled}
          disabledTooltip={disabledTooltip}
          disableAddFilterGroup={disableAddFilterGroup}
          expandAddFilter={expandAddFilter}
        />
      </Box>
      <FilterIconButton
        filters={filters}
        helpers={helpers}
        availableFilterKeys={keepDeletedCustomFieldFilters
          ? getStixFiltersDisplayedKeys(availableFilterKeys, filters)
          : availableFilterKeys}
        availableEntityTypes={availableEntityTypes}
        searchContext={searchContext}
        entityTypes={entityTypes}
        redirection={redirection}
        host={host}
        disableNestedFilterGroup={disableNestedFilterGroup}
      />
    </>
  );
};

export default FiltersWithIconButton;
