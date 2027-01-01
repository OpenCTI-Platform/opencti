import React, { FunctionComponent, MouseEvent, RefObject, useRef } from 'react';
import { ArrowDropDown, ArrowDropUp, MoreVert } from '@mui/icons-material';
import IconButton from '@common/button/IconButton';
import SimpleDraggable from 'react-draggable';
import { styled } from '@mui/material/styles';
import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { DataTableHeaderProps, DataTableVariant } from '../dataTableTypes';
import { useDataTableContext } from './DataTableContext';
import { isDataColumn } from '../dataTableColumnsConfig';

export const SELECT_COLUMN_SIZE = 42;
export const ICON_COLUMN_SIZE = 56;

// Marks the column menu button whichever way @common/button renders it: design-system button or MUI fallback.
const COLUMN_MENU_BUTTON_CLASS = 'DataTableHeader-columnMenu';
const COLUMN_MENU_BUTTON_OPEN_CLASS = `${COLUMN_MENU_BUTTON_CLASS}-open`;

const HeaderContainer = styled('div')(({ theme }) => ({
  flex: '0 0 auto',
  position: 'relative',
  display: 'flex',
  fontWeight: 'bold',
  justifyContent: 'space-between',
  alignItems: 'center',
  '& .react-draggable-dragging': {
    backgroundColor: theme.palette.primary.main,
  },
  // Out of the flow while hidden, so that the title has the whole width of the column. It keeps its box, not
  // `display: none`, because the panel of the columns stays anchored to it once the menu is closed.
  [`&:not(:hover) .${COLUMN_MENU_BUTTON_CLASS}:not(.${COLUMN_MENU_BUTTON_OPEN_CLASS})`]: {
    visibility: 'hidden',
    position: 'absolute',
    right: 0,
  },
  '&:hover': {
    '& .react-draggable': {
      backgroundColor: theme.palette.primary.main,
    },
  },
}));

const Label = styled('button', {
  shouldForwardProp: (prop) => prop !== 'sortable',
})<{ sortable?: boolean }>(({ theme, sortable }) => ({
  background: 'none',
  border: 'none',
  color: theme.palette.text.primary,
  fontWeight: 700,
  paddingLeft: theme.spacing(1),
  paddingRight: theme.spacing(1),
  display: 'flex',
  alignItems: 'center',
  whiteSpace: 'nowrap',
  overflow: 'hidden',
  fontSize: '12px',
  width: '100%',
  cursor: sortable ? 'pointer' : 'unset',
  '& svg': {
    flexShrink: 0,
  },
}));

const LabelText = styled('span')({
  minWidth: 0,
  overflow: 'hidden',
  textOverflow: 'ellipsis',
});

const Draggable = styled('div')(({ theme }) => ({
  position: 'absolute',
  top: '8px',
  right: 3,
  height: theme.spacing(4),
  width: 10,
  paddingLeft: 4,
  paddingRight: 4,
  backgroundClip: 'content-box',
  borderRadius: 2,
  cursor: 'col-resize',
}));

const DataTableHeader: FunctionComponent<DataTableHeaderProps> = ({
  column,
  setAnchorEl,
  isActive,
  setActiveColumn,
  containerRef,
  sortBy,
  orderAsc,
}) => {
  const draggableRef = useRef<HTMLDivElement>(null);

  const {
    columns,
    setColumns,
    availableFilterKeys,
    onSort,
    disableColumnMenu,
    variant,
    formatter: { t_i18n },
    tableWidthState: [tableWidth],
    hasColumnsCatalog,
    onApplyColumns,
    useDataTablePaginationLocalStorage: { viewStorage: { sortBy: viewSortBy, orderAsc: viewOrderAsc } },
  } = useDataTableContext();

  // To avoid spamming sorting (and calling API)
  const throttleSortColumn = (e: MouseEvent) => {
    const el = e.target as HTMLDivElement;
    el.style.setProperty('pointer-events', 'none');
    setTimeout(() => el.style.setProperty('pointer-events', 'auto'), 800);
    if (column.isSortable) onSort(column.id, !orderAsc);
  };

  const openColumnMenu = (e: MouseEvent) => {
    setActiveColumn(column);
    setAnchorEl(e.currentTarget);
  };

  const hasColumnMenu = !disableColumnMenu && (column.isSortable || (availableFilterKeys ?? []).includes(column.id));
  const cellWidth = Math.round(tableWidth * (column.percentWidth / 100));

  const header = (
    <HeaderContainer
      style={{ width: cellWidth }}
    >
      <div style={{ overflow: 'hidden', flex: 1 }} role="columnheader" aria-sort={sortBy ? (orderAsc ? 'ascending' : 'descending') : 'none'}>
        <Label type="button" sortable={column.isSortable} onClick={throttleSortColumn} disabled={!column.isSortable}>
          <LabelText>{t_i18n(column.label)}</LabelText>
          {sortBy && column.isSortable && (orderAsc ? <ArrowDropUp /> : <ArrowDropDown />)}
        </Label>
      </div>
      {hasColumnMenu && (
        <IconButton
          disableRipple
          aria-label={t_i18n('View more')}
          className={isActive ? `${COLUMN_MENU_BUTTON_CLASS} ${COLUMN_MENU_BUTTON_OPEN_CLASS}` : COLUMN_MENU_BUTTON_CLASS}
          onClick={openColumnMenu}
          sx={{
            marginRight: 1,
            opacity: 0.5,
            width: 24,
            '&:hover': {
              background: 'transparent',
            },
          }}
        >
          <MoreVert />
        </IconButton>
      )}

      {variant !== DataTableVariant.inline && variant !== DataTableVariant.widget && (
        <SimpleDraggable
          nodeRef={draggableRef as unknown as RefObject<HTMLDivElement>}
          position={{ x: 3, y: -3 }}
          axis="x"
          onStop={(_, { lastX }) => {
            if (containerRef?.current) {
              // Compute new width in percentage of the column.
              const containerWidth = containerRef.current.clientWidth;
              const columnWidth = (column.percentWidth * containerWidth) / 100;
              const newColumnWidth = columnWidth + lastX;
              const newPercentage = (newColumnWidth / containerWidth) * 100;
              if (newPercentage < 0) return;

              // Override the new percent width.
              let newColumns = columns.map((c) => {
                if (c.id === column.id) return { ...c, percentWidth: newPercentage };
                return c;
              });

              // Total width should be at least 100% so extend neighbor column if necessary.
              const sumPercentage = newColumns.reduce((acc, col) => acc + (col.percentWidth ?? 0), 0);
              if (sumPercentage < 100) {
                const maxOrder = Math.max(...newColumns.flatMap((c) => c.order ?? []));
                const neighborOrder = column.order < maxOrder ? column.order + 1 : column.order - 1;
                newColumns = newColumns.map((c) => {
                  if (c.order === neighborOrder) {
                    const percentWidth = c.percentWidth + (100 - sumPercentage);
                    return { ...c, percentWidth };
                  }
                  return c;
                });
              }

              if (hasColumnsCatalog) {
                // The columns of the user are kept for the list, with their new width.
                onApplyColumns(
                  // A width above the table is kept at 100: the view of the list does not hold more
                  newColumns.filter(isDataColumn).map(({ id, visible, percentWidth }) => ({ id, visible: visible ?? true, percentWidth: Math.min(percentWidth, 100) })),
                  { sortBy: viewSortBy, orderAsc: viewOrderAsc },
                  { delaySave: true },
                );
              } else {
                setColumns(newColumns);
              }
            }
          }}
        >
          <Draggable ref={draggableRef} />
        </SimpleDraggable>
      )}
    </HeaderContainer>
  );

  // Opened by the whole header, because the menu button takes the place of a part of the title on hover.
  // Aligned with the start of the header, where the title is: a column can be much wider than its title.
  return (
    <Tooltip>
      <TooltipTrigger asChild>{header}</TooltipTrigger>
      <TooltipContent align="start">{t_i18n(column.label)}</TooltipContent>
    </Tooltip>
  );
};

export default DataTableHeader;
