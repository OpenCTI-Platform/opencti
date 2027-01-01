import React, { CSSProperties, useMemo } from 'react';
import { Skeleton, Box } from '@mui/material';
import { Checkbox, IconButton } from '@filigran/design-system';
import { KeyboardArrowRightOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import { useNavigate } from 'react-router';
import type { DataTableCellProps, DataTableLineProps } from '../dataTableTypes';
import { DataTableVariant } from '../dataTableTypes';
import type { Theme } from '../../Theme';
import { getMainRepresentative } from '../../../utils/defaultRepresentatives';
import { SELECT_COLUMN_SIZE } from './DataTableHeader';
import { useDataTableContext } from './DataTableContext';
import { shouldOpenInNewTabMouseEvent } from 'src/utils/domEvent';
import { useDataTableExtraColumnsContext } from '../extraColumns/DataTableExtraColumnsContext';

const cellContainerStyle = (theme: Theme) => ({
  display: 'flex',
  height: theme.spacing(6),
  alignItems: 'center',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
  flex: '0 0 auto',
});

const DataTableLineDummy = () => {
  const theme = useTheme<Theme>();
  const { columns, tableWidthState: [tableWidth] } = useDataTableContext();
  return (
    <div style={{ display: 'flex' }}>
      {columns.filter((c) => c.visible).map((column) => (
        <div
          key={column.id}
          style={{
            paddingLeft: theme.spacing(0.5),
            paddingRight: theme.spacing(1),
            flex: '0 0 auto',
            width: column.percentWidth
              ? Math.round(tableWidth * (column.percentWidth / 100))
              : SELECT_COLUMN_SIZE,
          }}
        >
          <Skeleton variant="text" height={35} />
        </div>
      ))}
    </div>
  );
};

export const DataTableLinesDummy = ({ number = 10 }: { number?: number }) => (
  <>
    {Array(Math.min(number, 25)).fill(0).map((_, idx) => (
      <DataTableLineDummy key={idx} />
    ))}
  </>
);

/**
 * Lines shown before the table is built (e.g. while the columns of a list are loading): unlike DataTableLinesDummy,
 * they do not need the context of the table, so they can be rendered outside of it.
 */
export const DataTableLinesPlaceholder = ({ number = 10 }: { number?: number }) => (
  <div data-testid="datatable-lines-placeholder">
    {Array(Math.min(number, 25)).fill(0).map((_, idx) => (
      <Skeleton key={idx} variant="text" height={35} />
    ))}
  </div>
);

const DataTableCell = ({
  cell,
  data,
  isPending = false,
}: DataTableCellProps) => {
  const theme = useTheme<Theme>();
  const { useDataCellHelpers, tableWidthState: [tableWidth] } = useDataTableContext();
  const helpers = useDataCellHelpers(cell);

  const cellStyle: CSSProperties = {
    display: 'flex',
    paddingLeft: theme.spacing(1),
    paddingRight: theme.spacing(1),
    width: '100%',
    alignItems: 'center',
    gap: theme.spacing(0.5),
    fontSize: '13px',
  };

  return (
    <div
      role="gridcell"
      key={`${cell.id}_${data.id}`}
      style={{
        ...cellContainerStyle(theme),
        width: Math.round(tableWidth * (cell.percentWidth / 100)),
      }}
    >
      <div style={cellStyle}>
        {isPending
          ? <Skeleton variant="text" width="60%" />
          : cell.render?.(data, helpers) ?? (<div>-</div>)}
      </div>
    </div>
  );
};

const DataTableLine = ({
  row,
  index,
  onToggleShiftEntity,
}: DataTableLineProps) => {
  const navigate = useNavigate();
  const theme = useTheme<Theme>();

  const {
    columns,
    useLineData,
    getComputeLink,
    actions,
    icon,
    disableNavigation,
    onLineClick,
    selectOnLineClick,
    variant,
    startsWithAction,
    startsWithIcon,
    startColumnWidth,
    endsWithAction,
    endsWithNavigate,
    actionsColumnWidth,
    useDataTableToggle: {
      selectAll,
      deSelectedElements,
      selectedElements,
      onToggleEntity,
    },
    useDataTablePaginationLocalStorage: {
      viewStorage: { redirectionMode },
    },
    formatter: { t_i18n },
  } = useDataTableContext();

  const lineData = useLineData(row);
  // The columns the query of the list does not fetch, once loaded by the table.
  const extraColumns = useDataTableExtraColumnsContext()[lineData.id];
  const data = useMemo(
    () => (extraColumns ? { ...lineData, ...extraColumns.values } : lineData),
    [lineData, extraColumns],
  );

  // Memoize link to avoid recomputations
  let link = useMemo(() => getComputeLink(data), [data]);
  if (redirectionMode && redirectionMode !== 'overview' && link !== undefined) {
    link = `${link}/${redirectionMode}`;
  }

  const navigable = !disableNavigation && !onLineClick && !selectOnLineClick && !!link;
  const clickable = !!(navigable || selectOnLineClick || onLineClick);

  const handleSelectLine = (event: React.MouseEvent) => {
    if (event.shiftKey) {
      onToggleShiftEntity(index, data, event);
    } else {
      onToggleEntity(data, event);
    }
  };

  // A row's own action menus mount their drawers and dialogs inside this
  // subtree but render through a portal, and React bubbles their clicks back
  // here. Only a click physically inside the row is a row click.
  const isRowTarget = (event: React.MouseEvent) => event.currentTarget.contains(event.target as Node);

  const handleNavigate = (event: React.MouseEvent) => {
    if (!navigable || !link || !isRowTarget(event)) return;
    event.preventDefault();
    event.stopPropagation();

    if (shouldOpenInNewTabMouseEvent(event)) {
      window.open(link, '_blank');
    } else {
      navigate(link);
    }
  };

  const handleRowClick = (event: React.MouseEvent) => {
    if (!clickable || !isRowTarget(event)) return;
    event.preventDefault();
    event.stopPropagation();

    if (selectOnLineClick) {
      handleSelectLine(event);
    } else if (onLineClick) {
      onLineClick(data);
    } else {
      handleNavigate(event);
    }
  };

  const linkStyle: CSSProperties = {
    display: 'flex',
    color: 'inherit',
    borderBottom: `1px solid ${theme.palette.divider}`,
    cursor: clickable ? 'pointer' : 'unset',
  };

  const columnsOffset = useMemo(
    () => [startsWithAction, startsWithIcon].filter(Boolean).length,
    [startsWithAction, startsWithIcon],
  );

  return (
    <Box
      role="row"
      sx={{
        '&:hover > a': {
          backgroundColor: theme.palette.mode === 'dark'
            ? 'rgba(255, 255, 255, .1)'
            : 'rgba(0, 0, 0, .1)',
        },
      }}
    >
      <a
        style={linkStyle}
        href={navigable ? link : undefined}
        // We need both to handle accessibility and widget.
        onClick={variant !== DataTableVariant.widget
          ? handleRowClick
          : (variant === DataTableVariant.widget ? handleNavigate : undefined)}
        data-testid={getMainRepresentative(data)}
      >
        {(startsWithAction || startsWithIcon) && (
          <div
            key={`select_${data.id}`}
            style={{
              ...cellContainerStyle(theme),
              width: startColumnWidth,
            }}
          >
            {startsWithAction && (
              <Checkbox
                aria-label={t_i18n('Select line')}
                onClick={handleSelectLine}
                className="mx-2"
                checked={
                  (selectAll
                    && !((data.id || 'id') in (deSelectedElements || {})))
                  || (data.id || 'id') in (selectedElements || {})
                }
              />
            )}
            {(startsWithIcon && icon) && (
              <div style={{ display: 'flex', paddingLeft: 10 }}>
                {icon(data)}
              </div>
            )}
          </div>
        )}

        {columns.filter((c) => c.visible).slice(columnsOffset, (actions || disableNavigation) ? undefined : -1).map((column) => (
          <DataTableCell
            key={column.id}
            cell={column}
            data={data}
            isPending={!!column.onDemandField && !extraColumns?.fields.has(column.onDemandField)}
          />
        ))}

        {endsWithAction && (
          <div
            key={`navigate_${data.id}`}
            style={{
              ...cellContainerStyle(theme),
              width: actionsColumnWidth ?? SELECT_COLUMN_SIZE,
              overflow: 'initial',
            }}
          >
            {actions && actions(data)}
            {endsWithNavigate && (
              <IconButton
                variant="default"
                priority="tertiary"
                aria-label={t_i18n('Open link')}
                onClick={() => (link ? navigate(link) : undefined)}
                icon={<KeyboardArrowRightOutlined />}
              />
            )}
          </div>
        )}
      </a>
    </Box>
  );
};

export default DataTableLine;
