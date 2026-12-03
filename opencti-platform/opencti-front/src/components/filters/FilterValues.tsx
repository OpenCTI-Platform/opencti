import React, { Fragment, FunctionComponent } from 'react';
import { last } from 'ramda';
import Tooltip from '@mui/material/Tooltip';
import Box from '@mui/material/Box';
import { Chip } from '@filigran/design-system';
import { ChipOwnProps } from '@mui/material/Chip';
import { WarningOutlined } from '@mui/icons-material';
import { Link } from 'react-router';
import { useFormatter } from '../i18n';
import {
  convertOperatorToIcon,
  FiltersRestrictions,
  isFilterEditable,
  isFilterGroupNotEmptyShallow,
  isGenericNestedFilterDefinition,
  isNumericFilter,
  isRegardingOfFilterWarning,
  useFilterDefinition,
} from '../../utils/filters/filtersUtils';
import { isDateIntervalTranslatable, translateDateInterval, truncate } from '../../utils/String';
import FilterValuesContent from '../FilterValuesContent';
import { FilterRepresentative } from './FiltersModel';
import { Filter } from '../../utils/filters/filtersHelpers-types';
import useSchema from '../../utils/hooks/useSchema';
import FilterValuesForDynamicSubKey from './FilterValuesForDynamicSubKey';
import { useTheme } from '@mui/material/styles';
import { Stack } from '@mui/material';
import type { WidgetHost } from '../../utils/widget/widget';
import Button from '@common/button/Button';
import { useOptionalDashboardVariableDefinitions } from '../dashboard/DashboardVariablesContext';
import { getVariableTokenLabel } from '../dashboard/dashboardVariableTokenLabel';

// The prop only ever arrives as 'warning' or 'success' (WidgetFilters, 4 call
// sites), so it maps to two tones; absent keeps the library default.
const chipSeverity = (color?: string) => {
  if (color === 'warning') return 'high' as const;
  if (color === 'success') return 'low' as const;
  return undefined;
};

interface FilterValuesProps {
  label: string | React.JSX.Element;
  tooltip?: boolean;
  currentFilter: Filter;
  parentFilter?: Filter;
  filtersRepresentativesMap: Map<string, FilterRepresentative>;
  redirection?: boolean;
  handleSwitchLocalMode?: (filter: Filter) => void;
  onClickLabel?: (event: React.MouseEvent<HTMLButtonElement>) => void;
  isReadWriteFilter?: boolean;
  chipColor?: ChipOwnProps['color'];
  noLabelDisplay?: boolean;
  entityTypes?: string[];
  filtersRestrictions?: FiltersRestrictions;
  host?: WidgetHost;
}

const FilterValues: FunctionComponent<FilterValuesProps> = ({
  label,
  tooltip,
  parentFilter,
  currentFilter,
  filtersRepresentativesMap,
  redirection,
  handleSwitchLocalMode,
  onClickLabel,
  isReadWriteFilter,
  chipColor,
  noLabelDisplay,
  entityTypes,
  filtersRestrictions,
  host,
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme();
  const { schema: { scos } } = useSchema();
  // Only in a dashboard providing its variables: anywhere else a token-looking value stays a literal.
  const variables = useOptionalDashboardVariableDefinitions();

  const filterKey = currentFilter.key;
  const filterOperator = currentFilter.operator;
  const filterValues = currentFilter.values;
  const isOperatorNil = ['nil', 'not_nil'].includes(filterOperator ?? 'eq');
  const isOperatorChange = ['has_changed', 'not_has_changed'].includes(filterOperator ?? 'eq');
  // A hook: called on every render, before the special cases below return early.
  const filterDefinition = useFilterDefinition(filterKey, entityTypes);
  const deactivatePopoverMenu = !isFilterEditable(filtersRestrictions, filterKey, filterValues) || !isReadWriteFilter;

  const buttonStyles = {
    minWidth: 'unset',
    minHeight: 'unset',
    height: 'unset',
    background: 'none',
    border: 'none',
    padding: 0,
    font: 'inherit',
    color: 'inherit',
    backgroundColor: 'inherit !important',
    cursor: 'pointer',
    '&:hover': {
      textDecorationLine: 'underline',
    },
    ...(tooltip && {
      pointerEvents: 'none',
    }),
  };

  // A read-only filter has no editor to open: its label is plain text, not a
  // focusable button that does nothing.
  const filterLabel = deactivatePopoverMenu || !onClickLabel
    ? (
        <Box component="span" sx={{ display: 'inline-flex', alignItems: 'center' }}>
          <strong>{label}</strong>
        </Box>
      )
    : (
        <Button type="button" sx={buttonStyles} onClick={onClickLabel}>
          <strong>
            {label}
          </strong>
        </Button>
      );

  // special case for nil/not_nil
  if (isOperatorNil) {
    return (
      <>
        {filterLabel}{' '}
        <span>
          {filterOperator === 'nil' ? t_i18n('is empty') : t_i18n('is not empty')}
        </span>
      </>
    );
  }

  // special case for has_changed/not_has_changed
  if (isOperatorChange) {
    return (
      <>
        {filterLabel}{' '}
        <span>
          {filterOperator === 'has_changed' ? t_i18n('has changed') : t_i18n('has not changed')}
        </span>
      </>
    );
  }

  // special case for within operator in a 'last XX' format (ie : value1 is a relative date before now, and value2 is 'now')
  if (filterOperator === 'within'
    && isDateIntervalTranslatable(filterValues)
  ) {
    const relativeValue = translateDateInterval(filterValues, t_i18n);
    return (
      <>
        {filterLabel}{' '}
        <span>
          {relativeValue}
        </span>
      </>
    );
  }

  // general cases

  // generic nested keys (e.g. coverage_information): one operator per sub-filter, shown in the definition order
  if (isGenericNestedFilterDefinition(filterDefinition)) {
    const subFilterTexts = (filterDefinition?.subFilters ?? []).flatMap((subFilterDefinition) => {
      const subFilter = (filterValues as unknown as Filter[]).find((value) => value.key === subFilterDefinition.filterKey);
      if (!subFilter || subFilter.values.length === 0) {
        return [];
      }
      const subValues = subFilter.values.join(', ');
      if (isNumericFilter(subFilterDefinition.type)) {
        // same symbols as the other filter chips, with their leading non-breaking space
        return [{ key: subFilterDefinition.filterKey, text: <>{convertOperatorToIcon(subFilter.operator ?? 'eq')} {subValues}</> }];
      }
      // an equal value reads without its symbol (Coverage detection < 20), a negated one shows ≠ like the other filter chips
      const operatorIcon = subFilter.operator === 'not_eq' ? convertOperatorToIcon('not_eq') : null;
      return [{ key: subFilterDefinition.filterKey, text: <>{operatorIcon} {subValues}</> }];
    });
    return (
      <>
        {filterLabel}
        {subFilterTexts.map(({ key, text }) => (
          <span key={key}>{text}</span>
        ))}
      </>
    );
  }
  const values = filterValues.map((id) => {
    const isLocalModeSwitchable = isReadWriteFilter
      && handleSwitchLocalMode
      && !filtersRestrictions?.preventLocalModeSwitchingFor?.includes(filterKey)
      && isFilterEditable(filtersRestrictions, filterKey, filterValues);
    const localModeStyle = {
      minWidth: 'unset',
      minHeight: 'unset',
      background: 'none',
      color: 'inherit',
      display: 'inline-block',
      borderRadius: 0,
      margin: '0 5px 0 5px',
      padding: '0 5px 0 5px',
      cursor: 'pointer',
      backgroundColor: theme.palette.action?.disabled,
      fontWeight: 'unset',
      fontFamily: 'Consolas, monaco, monospace',
      textTransform: 'inherit',
      ...(tooltip && {
        // The library Button carries its own 14px type in an 11px tooltip, so the pill outgrew every word beside it.
        fontSize: 'inherit',
        lineHeight: 'inherit',
        height: 'auto',
        pointerEvents: 'none',
      }),
      ...(isLocalModeSwitchable && {
        '&:hover': {
          textDecorationLine: 'underline',
          backgroundColor: theme.palette.text?.disabled,
        },
      }),
    };
    const operatorOnClick = isLocalModeSwitchable ? () => handleSwitchLocalMode(currentFilter) : undefined;
    const value = filtersRepresentativesMap.get(id) ? filtersRepresentativesMap.get(id)?.value : id;
    const isRegardingOfFilter = parentFilter?.key === 'regardingOf' || parentFilter?.key === 'dynamicRegardingOf';
    // A variable token is shown under the variable name, never through the representatives (that cannot resolve it).
    const tokenLabel = getVariableTokenLabel(id, variables, t_i18n);
    const variableToken = tokenLabel !== null && (
      <span
        data-variable-token={tokenLabel.variableId}
        style={{
          fontStyle: 'italic',
          color: tokenLabel.isDeleted ? theme.palette.error.main : theme.palette.primary.main,
          ...(tooltip && { whiteSpace: 'normal', overflowWrap: 'anywhere', wordBreak: 'break-word' }),
        }}
      >
        {tooltip ? tokenLabel.label : truncate(tokenLabel.label, 20)}
      </span>
    );
    return (
      <Fragment key={id}>
        {filterOperator === 'within'
          ? (
              <>
                {filterValues[0] === id && <span>[</span>}
                {variableToken || (
                  <FilterValuesContent
                    isFilterTooltip={!!tooltip}
                    filterKey={filterKey}
                    id={id}
                    value={value}
                    filterDefinition={filterDefinition}
                    filterOperator={filterOperator}
                    host={host}
                  />
                )}
                <span>
                  {last(filterValues) === id ? ']' : ', '}
                </span>
              </>
            )
          : (
              <>
                {variableToken || (
                  <FilterValuesContent
                    redirection={tooltip ? false : redirection}
                    isFilterTooltip={!!tooltip}
                    filterKey={filterKey}
                    id={id}
                    value={value}
                    filterDefinition={filterDefinition}
                    filterOperator={filterOperator}
                    host={host}
                  />
                )}
                {last(filterValues) !== id && isRegardingOfFilter
                  && <span style={{ marginRight: 2 }}>,</span>
                }
                {last(filterValues) !== id && !isRegardingOfFilter
                  && (
                    <Button
                      type="button"
                      sx={localModeStyle}
                      onClick={operatorOnClick}
                      disabled={!operatorOnClick}
                    >
                      {t_i18n((currentFilter.mode ?? 'or').toUpperCase())}
                    </Button>
                  )
                }
              </>
            )
        }
      </Fragment>
    );
  });

  if (filterKey === 'regardingOf' || filterKey === 'dynamicRegardingOf') {
    const sortedFilterValues = [...filterValues].sort((a, b) => -a.key.localeCompare(b.key)); // display type first, then id

    // add warning for (relationship type / ids) combinations that may not display all the results because of denormalization
    const isWarning = isRegardingOfFilterWarning(currentFilter, scos.map((n) => n.id), filtersRepresentativesMap);

    return (
      <Stack direction="row" sx={{ alignItems: 'center' }}>
        {isWarning && (
          <Tooltip title={
            t_i18n('All the results may not be displayed for these filter values, {link} for more information.', {
              values: {
                link: (
                  <Link target="_blank" to="https://docs.opencti.io/latest/reference/filters/?h=regarding#the-regardingof-filter-key">
                    {t_i18n('read documentation')}
                  </Link>
                ),
              },
            })
          }
          >
            <WarningOutlined
              color="inherit"
              style={{ fontSize: 20, color: theme.palette.error.main, marginRight: 4 }}
            />
          </Tooltip>
        )}
        {filterLabel}{' '}
        <Box sx={{ display: 'flex', flexDirection: 'row', alignItems: 'center', overflow: 'hidden' }}>
          {sortedFilterValues
            .map((val) => {
              const subKey = val.key;
              const keyLabel = (
                <>
                  {truncate(t_i18n(subKey), 20)}
                  <>&nbsp;=</>
                </>
              );
              if (subKey === 'dynamic') {
                const [dynamicValue] = val.values;
                if (!isFilterGroupNotEmptyShallow(dynamicValue)) {
                  return <div key={val.key} />;
                }
                return (
                  <FilterValuesForDynamicSubKey
                    key={val.key}
                    filterValue={dynamicValue}
                    chipColor={chipColor}
                  />
                );
              }
              return (
                <Fragment key={val.key}>
                  <Tooltip
                    title={(
                      <FilterValues
                        label={keyLabel}
                        tooltip={true}
                        parentFilter={currentFilter}
                        currentFilter={val}
                        filtersRepresentativesMap={filtersRepresentativesMap}
                        host={host}
                      />
                    )}
                  >
                    <Box
                      sx={{
                        px: 0.5,
                      }}
                    >
                      <FilterValues
                        label={keyLabel}
                        tooltip={false}
                        parentFilter={currentFilter}
                        currentFilter={val}
                        filtersRepresentativesMap={filtersRepresentativesMap}
                        redirection
                        noLabelDisplay={true}
                        host={host}
                      />
                    </Box>
                  </Tooltip>
                </Fragment>
              );
            })
          }
        </Box>
      </Stack>
    );
  }
  if (noLabelDisplay) {
    return (
      <>{values}</>
    );
  }
  if (filterKey === 'dynamicFrom' || filterKey === 'dynamicTo') {
    return (
      <>
        {filterLabel}{' '}
        <Chip
          label={t_i18n('Dynamic filter')}
          severity={chipSeverity(chipColor)}
        />
      </>
    );
  }
  return (
    <>
      {filterLabel}{' '}
      {values}
    </>
  );
};

export default FilterValues;
