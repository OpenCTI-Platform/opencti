import React, { CSSProperties, FunctionComponent, useMemo, useRef, useState } from 'react';
import { AddOutlined, DragIndicatorOutlined } from '@mui/icons-material';
import IconButton from '@common/button/IconButton';
import Menu from '@mui/material/Menu';
import { DragDropContext, Draggable, DraggableLocation, Droppable } from '@hello-pangea/dnd';
import MenuItem from '@mui/material/MenuItem';
import { PopoverProps } from '@mui/material/Popover';
import { useTheme } from '@mui/material/styles';
import Box from '@mui/material/Box';
import { UNKNOWN_ENTITIES_LOCAL_STORAGE_KEY } from '@components/SearchBulkUnknownEntities';
import { DataTableColumn, DataTableColumns, DataTableHeadersProps, DataTableVariant } from '../dataTableTypes';
import DataTableHeader, { SELECT_COLUMN_SIZE } from './DataTableHeader';
import type { Theme } from '../../Theme';
import { useDataTableContext } from './DataTableContext';
import DataTableColumnsPanel from './DataTableColumnsPanel';
import useDataTableViewsEnabled from '../useDataTableViewsEnabled';
import { Checkbox } from '@filigran/design-system';

const DataTableHeaders: FunctionComponent<DataTableHeadersProps> = ({
  dataTableToolBarComponent,
}) => {
  const theme = useTheme<Theme>();
  const {
    columns,
    setColumns,
    useDataTableToggle: {
      selectAll,
      numberOfSelectedElements,
      handleToggleSelectAll,
    },
    formatter: { t_i18n },
    availableFilterKeys,
    onAddFilter,
    onSort,
    disableToolBar,
    removeSelectAll,
    startsWithAction,
    startsWithIcon,
    endsWithAction,
    actionsColumnWidth,
    startColumnWidth,
    visibleWidth,
    useDataTablePaginationLocalStorage: {
      viewStorage: { sortBy, orderAsc },
    },
    storageKey,
    variant,
    isViewsAvailable,
  } = useDataTableContext();
  const isViewsFeatureEnabled = useDataTableViewsEnabled();
  const containerRef = useRef<HTMLDivElement | null>(null);

  const [activeColumn, setActiveColumn] = useState<DataTableColumn | undefined>();
  const [anchorEl, setAnchorEl] = useState<PopoverProps['anchorEl']>(null);
  const handleClose = () => {
    setAnchorEl(null);
    setActiveColumn(undefined);
  };
  // The "Columns" panel (and the views of the list) can also be opened from the menu of a column header,
  // like from the table settings: it opens under the same column.
  const [columnsPanelAnchor, setColumnsPanelAnchor] = useState<HTMLElement | null>(null);
  const canManageColumns = isViewsFeatureEnabled && variant === DataTableVariant.default;
  // Only the lists that offer attributes to add have the "+": the other ones can only show, hide and reorder columns.
  const canAddColumns = canManageColumns && isViewsAvailable;
  const openColumnsPanel = () => {
    setColumnsPanelAnchor(anchorEl as HTMLElement | null);
    handleClose();
  };

  const handleToggleVisibility = (columnId: string) => {
    const newColumns = [...columns];
    const currentColumn = newColumns.find(({ id }) => id === columnId);
    if (!currentColumn) {
      return;
    }
    currentColumn.visible = currentColumn.visible ?? true;
    setColumns(newColumns);
  };

  const draggableColumns = useMemo(() => columns.filter(({ id }) => !['select', 'navigate', 'icon'].includes(id)), [columns]);

  const hasSelectedElements = numberOfSelectedElements > 0 || selectAll;
  const checkboxStyle: CSSProperties = {
    background: hasSelectedElements && !removeSelectAll
      ? theme.palette.background.accent
      : 'transparent',
    minWidth: startColumnWidth,
    // The row is a 42px flex line whose default `align-items: stretch` made this slot full height while the 16px
    // library checkbox stayed at its top edge, so the box sat above the column labels it belongs to.
    display: 'flex',
    alignItems: 'center',
  };

  const showToolbar = (numberOfSelectedElements > 0 && !disableToolBar)
    || (storageKey === UNKNOWN_ENTITIES_LOCAL_STORAGE_KEY && selectAll); // case of DataTableWithoutFragment

  // The row is as wide as the columns, which can be wider than the table once a column is widened.
  // The toolbar replacing it is kept within the visible part of the table so that none of its actions is cut off.
  const toolbarStyle: CSSProperties = showToolbar
    ? { position: 'sticky', left: 0, maxWidth: visibleWidth || undefined }
    : {};

  return (
    <div ref={containerRef} style={{ display: 'flex', height: 42, ...toolbarStyle }}>
      {(startsWithAction || startsWithIcon) && (
        <div data-testid="dataTableCheckAll" style={checkboxStyle}>
          {(startsWithAction && !removeSelectAll) && (
            <Checkbox
              aria-label={t_i18n('Select all')}
              checked={selectAll}
              className="mx-2"
              onCheckedChange={() => handleToggleSelectAll?.()}
              disabled={!handleToggleSelectAll}
            />
          )}
          {startsWithIcon && (
            <Box sx={{
              marginRight: 1,
              flex: '0 0 auto',
              paddingLeft: 0,
            }}
            />
          ) }
        </div>
      )}

      {showToolbar ? dataTableToolBarComponent : (
        <>
          {anchorEl && (
            <Menu anchorEl={anchorEl} open={Boolean(anchorEl)} onClose={handleClose}>
              {columns.some(({ id }) => id === 'todo-navigate') && (
                <DragDropContext
                  key={(new Date()).toString()}
                  onDragEnd={({ source, destination }) => {
                    const result = Array.from(draggableColumns);
                    const [removed] = result.splice(source.index, 1);
                    result.splice((destination as DraggableLocation).index, 0, removed);

                    const newColumns: DataTableColumns = [
                      columns.at(0),
                      ...(result.map((c, index) => {
                        const currentColumn = columns.find(({ id }) => id === c.id);
                        return ({ ...currentColumn, order: index });
                      })),
                      columns.at(-1),
                    ] as DataTableColumns;

                    setColumns(newColumns);
                  }}
                >
                  <Droppable droppableId="droppable-list">
                    {(provided) => (
                      <div ref={provided.innerRef} {...provided.droppableProps}>
                        {draggableColumns.map((c, index) => (
                          <Draggable
                            key={index}
                            draggableId={c.id}
                            index={index}
                          >
                            {(item) => (
                              <MenuItem
                                ref={item.innerRef}
                                {...item.draggableProps}
                                {...item.dragHandleProps}
                              >
                                <DragIndicatorOutlined fontSize="small" />
                                <Checkbox
                                  aria-label={c.label}
                                  onClick={() => handleToggleVisibility(c.id)}
                                  checked={c.visible}
                                />
                                {c.label}
                              </MenuItem>
                            )}
                          </Draggable>
                        ))}
                        {provided.placeholder}
                      </div>
                    )}
                  </Droppable>
                </DragDropContext>
              )}
              {activeColumn?.isSortable && (<MenuItem onClick={() => onSort(activeColumn.id, true)}>{t_i18n('Sort Asc')}</MenuItem>)}
              {activeColumn?.isSortable && (<MenuItem onClick={() => onSort(activeColumn.id, false)}>{t_i18n('Sort Desc')}</MenuItem>)}
              {(activeColumn && availableFilterKeys?.includes(activeColumn.id)) && (
                <MenuItem
                  onClick={() => {
                    onAddFilter(activeColumn.id);
                    handleClose();
                  }}
                >
                  {t_i18n('Add filtering')}
                </MenuItem>
              )}
              {canManageColumns && (
                <MenuItem onClick={openColumnsPanel}>
                  {isViewsAvailable ? t_i18n('Columns and views') : t_i18n('Columns')}
                </MenuItem>
              )}
            </Menu>
          )}

          {columns
            .filter(({ id, visible }) => !['select', 'navigate', 'icon'].includes(id) && visible)
            .map((column) => (
              <DataTableHeader
                key={column.id}
                column={column}
                setAnchorEl={setAnchorEl}
                isActive={activeColumn?.id === column.id}
                setActiveColumn={setActiveColumn}
                containerRef={containerRef}
                sortBy={sortBy === column.id}
                orderAsc={!!orderAsc}
              />
            ))}

          {(endsWithAction) && (
            <div
              style={{
                width: actionsColumnWidth ?? SELECT_COLUMN_SIZE,
                flex: '0 0 auto',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              {canAddColumns && (
                // The "+" of the end of the headers: adds attributes as columns, and opens the views of the list.
                // It is a normal cell, not a sticky one: on a table wider than the screen it scrolls with the headers
                // instead of covering the last ones (the settings menu and the header menus open the same panel).
                <IconButton
                  size="small"
                  aria-label={t_i18n('Columns and views')}
                  tooltip={t_i18n('Columns and views')}
                  onClick={(event) => setColumnsPanelAnchor(event.currentTarget)}
                >
                  <AddOutlined fontSize="small" />
                </IconButton>
              )}
            </div>
          )}
        </>
      )}
      {canManageColumns && columnsPanelAnchor && (
        <DataTableColumnsPanel anchorEl={columnsPanelAnchor} onClose={() => setColumnsPanelAnchor(null)} />
      )}
    </div>
  );
};

export default DataTableHeaders;
