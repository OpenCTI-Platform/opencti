import React, { useState } from 'react';
import { DragDropContext, Draggable, Droppable, type DropResult } from '@hello-pangea/dnd';
import { Menu, MenuContent, MenuTrigger, Tabs, TabsList, TabsTrigger } from '@filigran/design-system';
import Button from '@common/button/Button';
import { AddOutlined, GroupOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../Theme';
import { useFormatter } from '../../../i18n';
import useAuth from '../../../../utils/hooks/useAuth';
import { useDataTableContext } from '../../components/DataTableContext';
import useTabsPushAnimation from './useTabsPushAnimation';
import { DEFAULT_VIEW_ID } from '../model/dataTableViewState';
import { useDataTableSavedFilters } from './DataTableSavedFiltersMenuItems';
import DataTableViewBar from './DataTableViewBar';
import TabNameInput from './tabs/TabNameInput';
import ViewTab from './tabs/ViewTab';
import DataTableViewsMenu from './tabs/DataTableViewsMenu';
import { CREATE_VIEW_TAB, isShared, TAB_NAME_MAX_WIDTH } from './tabs/tabsConstants';

/**
 * The tabs of the views of a list: the default view and the views the user keeps open (a few: the other views are in All views). The "+" creates a view at once, with the default
 * filters and columns of the list, and its name is typed in its tab. What changed in the open view is told and saved from the right of the row.
 */
const DataTableViewTabs = () => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const { views } = useDataTableContext();
  const { me } = useAuth();
  const [isAllViewsOpen, setIsAllViewsOpen] = useState(false);
  const savedFilters = useDataTableSavedFilters(!!views);
  const { containerRef, registerTab } = useTabsPushAnimation(views?.tabIds ?? []);
  if (!views) return null;

  // The menu of all the views is there for what the tabs do not show: a view whose tab is closed, a saved filter
  const hasAllViews = (views.views ?? []).some(({ id }) => !views.tabIds.includes(id)) || savedFilters.length > 0;

  const getName = (viewId: string) => (
    viewId === DEFAULT_VIEW_ID ? t_i18n('Default view') : (views.views?.find(({ id }) => id === viewId)?.name ?? viewId)
  );
  // The name of a view, on one line: a long name ends with an ellipsis (the whole name is the title of the tab)
  const renderLabel = (text: string, isModified: boolean) => (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: theme.spacing(0.5), minWidth: 0, maxWidth: TAB_NAME_MAX_WIDTH }}>
      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{text}</span>
      {isModified && <span role="img" aria-label={t_i18n('Unsaved changes')}>•</span>}
    </span>
  );

  const renderTab = (viewId: string) => {
    const view = views.views?.find(({ id }) => id === viewId);
    if (views.renamingViewId === viewId && view) {
      return <TabNameInput initialName={view.name} onCommit={(name) => views.renameView(viewId, name)} />;
    }
    return (
      <ViewTab
        views={views}
        viewId={viewId}
        title={getName(viewId)}
        icon={view && isShared(view, me.id) ? <GroupOutlined /> : undefined}
      >
        {renderLabel(getName(viewId), views.isViewModified(viewId))}
      </ViewTab>
    );
  };
  // Dragging a tab to another place changes the order of the tabs (the first one is the view the user opens first)
  const onDragEnd = ({ source, destination }: DropResult) => {
    if (destination && destination.index !== source.index) views.reorderTabs(source.index, destination.index);
  };

  return (
    <DragDropContext onDragEnd={onDragEnd}>
      <div style={{ marginBottom: theme.spacing(1) }}>
        <Tabs
          value={views.activeViewId}
          onValueChange={(value) => {
            if (value === CREATE_VIEW_TAB) views.createView();
            else views.openView(value);
          }}
          panels="external"
        >
          <TabsList
            aria-label={t_i18n('Views')}
            actions={(
              <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
                <DataTableViewBar />
                {hasAllViews && (
                  <Menu modal={false} open={isAllViewsOpen} onOpenChange={setIsAllViewsOpen}>
                    <MenuTrigger asChild>
                      <Button variant="tertiary" size="small">{t_i18n('All views')}</Button>
                    </MenuTrigger>
                    <MenuContent align="end">
                      <DataTableViewsMenu
                        views={views}
                        savedFilters={savedFilters}
                        onDelete={(viewId) => {
                          setIsAllViewsOpen(false);
                          views.openDialog({ type: 'delete', viewId });
                        }}
                      />
                    </MenuContent>
                  </Menu>
                )}
              </div>
            )}
          >
            {/* The tabs of the row can be dragged to change their order, like the tabs of a browser */}
            <Droppable droppableId="view-tabs" direction="horizontal">
              {(droppable) => (
                <div
                  ref={(element) => {
                    droppable.innerRef(element);
                    containerRef.current = element;
                  }}
                  {...droppable.droppableProps}
                  // The tab that leaves the row slides out of this element
                  style={{ position: 'relative', display: 'inline-flex', alignItems: 'center', minWidth: 0 }}
                >
                  {views.tabIds.map((viewId, index) => (
                    // A tab is a button: the library ignores a drag that starts on a button unless it is told not to
                    <Draggable key={viewId} draggableId={viewId} index={index} isDragDisabled={views.renamingViewId === viewId} disableInteractiveElementBlocking>
                      {(drag) => (
                        <div
                          ref={drag.innerRef}
                          {...drag.draggableProps}
                          {...drag.dragHandleProps}
                          // The tabs are reached with the keyboard as tabs: the handle is not another stop
                          tabIndex={-1}
                          style={{ ...drag.draggableProps.style, display: 'inline-flex', alignItems: 'center', userSelect: 'none', minWidth: 0 }}
                        >
                          {/* The element that slides when the row is pushed to the left, apart from the one the drag of the tabs moves */}
                          <div ref={registerTab(viewId)} data-tab-id={viewId} style={{ display: 'inline-flex', alignItems: 'center', minWidth: 0 }}>
                            {renderTab(viewId)}
                          </div>
                        </div>
                      )}
                    </Draggable>
                  ))}
                  {droppable.placeholder}
                </div>
              )}
            </Droppable>
            <TabsTrigger
              value={CREATE_VIEW_TAB}
              aria-label={t_i18n('New view')}
              title={t_i18n('Create a new view')}
              disabled={views.isSaving}
              tabIndex={0}
              icon={<AddOutlined />}
            />
          </TabsList>
        </Tabs>
      </div>
    </DragDropContext>
  );
};

export default DataTableViewTabs;
