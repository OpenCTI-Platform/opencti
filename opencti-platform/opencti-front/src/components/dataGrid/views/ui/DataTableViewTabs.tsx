import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { DragDropContext, Draggable, Droppable, type DropResult } from '@hello-pangea/dnd';
import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger, Tabs, TabsList, TabsTrigger } from '@filigran/design-system';
import Button from '@common/button/Button';
import {
  AddOutlined,
  CloseOutlined,
  ContentCopyOutlined,
  DeleteOutlined,
  EditOutlined,
  GroupOutlined,
  KeyboardArrowDownOutlined,
  LinkOutlined,
  ShareOutlined,
  StarBorderOutlined,
  StarOutlined,
} from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../Theme';
import { useFormatter } from '../../../i18n';
import useAuth from '../../../../utils/hooks/useAuth';
import { MESSAGING$ } from '../../../../relay/environment';
import { useDataTableContext } from '../../components/DataTableContext';
import useTabsPushAnimation from './useTabsPushAnimation';
import { DEFAULT_VIEW_ID } from '../model/dataTableViewState';
import { buildViewOptions } from '../model/dataTableViewsUtils';
import DataTableSavedFiltersMenuItems, { type SavedFilterNode, useDataTableSavedFilters } from './DataTableSavedFiltersMenuItems';
import DataTableViewBar from './DataTableViewBar';
import type { DataTableViewNode } from '../model/dataTableViewTypes';
import type { DataTableViewsController } from '../state/useDataTableViewsController';

// The "+" is the last tab of the row, and creates a view instead of showing one.
const CREATE_VIEW_TAB = '__create-view__';
const TAB_NAME_MAX_WIDTH = 180;
const DESTRUCTIVE_COLOR = 'var(--color-feedback-error-primary)';
// What a tab keeps when the row is narrow: the tabs shrink (their names end with an ellipsis) so that the "+" always shows
const TAB_MIN_WIDTH = 96;

// A view of somebody else is shared with the user. The members of a view are only given to the ones who manage it: the creator knows
// it is shared when it has members other than the creator.
const isShared = (view: DataTableViewNode, meId: string) => (
  view.creator_id !== meId || (view.authorizedMembers ?? []).some((member) => member.member_id !== view.creator_id)
);

/**
 * The name of a view, typed in its tab: Enter keeps it, Escape or an empty name leaves the view as it is.
 * A compact input of the height of a tab (the field of the design system has a label and a helper row, which would
 * make the row of the tabs taller).
 */
const TabNameInput = ({ initialName, onCommit }: { initialName: string; onCommit: (name: string) => void }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [value, setValue] = useState(initialName);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const isDone = useRef(false);
  useEffect(() => {
    inputRef.current?.focus();
    inputRef.current?.select();
  }, []);
  const done = (name: string) => {
    if (isDone.current) return;
    isDone.current = true;
    onCommit(name);
  };
  return (
    <input
      ref={inputRef}
      aria-label={t_i18n('View name')}
      value={value}
      maxLength={255}
      onChange={(event) => setValue(event.target.value)}
      onKeyDown={(event) => {
        if (event.key === 'Enter') done(value);
        if (event.key === 'Escape') done(initialName);
      }}
      onBlur={() => done(value)}
      style={{
        flex: '0 1 200px',
        minWidth: TAB_MIN_WIDTH,
        alignSelf: 'center',
        boxSizing: 'border-box',
        width: 200,
        height: 28,
        padding: theme.spacing(0, 1),
        font: 'inherit',
        color: theme.palette.text.primary,
        background: theme.palette.background.paper,
        border: `1px solid ${theme.palette.primary.main}`,
        borderRadius: theme.shape.borderRadius,
        outline: 'none',
      }}
    />
  );
};

/**
 * Whether the tab of a view has actions. The default view of the platform has one only when the user opens another view first
 * (to open the default view first again): without it, there is no menu to open.
 */
const hasViewActions = (views: DataTableViewsController, viewId: string) => viewId !== DEFAULT_VIEW_ID || !!views.defaultViewId;

/** Actions on a view: rename it, share it, open it first, copy its link, then (below the separator) close its tab, delete it. */
const ViewActionItems = ({ views, viewId }: { views: DataTableViewsController; viewId: string }) => {
  const { t_i18n } = useFormatter();
  const view = views.views?.find(({ id }) => id === viewId);
  const isDefault = viewId === DEFAULT_VIEW_ID;
  const isMyDefault = isDefault ? !views.defaultViewId : views.defaultViewId === viewId;
  const canManage = views.canManage(view);
  const copyLink = () => {
    navigator.clipboard?.writeText(views.getViewLink(viewId))
      .then(() => MESSAGING$.notifySuccess(t_i18n('Link copied')))
      .catch(() => MESSAGING$.notifyError(t_i18n('The link could not be copied')));
  };

  return (
    <>
      {view && canManage && (
        <MenuItem startIcon={<EditOutlined fontSize="small" />} onSelect={() => views.startRename(viewId)}>{t_i18n('Rename')}</MenuItem>
      )}
      {view && canManage && views.canShare && (
        <MenuItem startIcon={<ShareOutlined fontSize="small" />} onSelect={() => views.openDialog({ type: 'share', viewId })}>
          {t_i18n('Share view')}
        </MenuItem>
      )}
      {!isMyDefault && (
        <MenuItem startIcon={<StarBorderOutlined fontSize="small" />} onSelect={() => views.setDefault(isDefault ? undefined : viewId)}>
          {t_i18n('Set as my default view')}
        </MenuItem>
      )}
      {isMyDefault && !isDefault && (
        <MenuItem startIcon={<StarOutlined fontSize="small" />} onSelect={() => views.setDefault(undefined)}>
          {t_i18n('Remove as my default view')}
        </MenuItem>
      )}
      {view && (
        <MenuItem startIcon={<ContentCopyOutlined fontSize="small" />} onSelect={() => views.duplicateView(viewId)}>
          {t_i18n('Duplicate view')}
        </MenuItem>
      )}
      {view && <MenuItem startIcon={<LinkOutlined fontSize="small" />} onSelect={copyLink}>{t_i18n('Copy link')}</MenuItem>}
      {view && (
        <>
          <MenuSeparator />
          <MenuItem startIcon={<CloseOutlined fontSize="small" />} onSelect={() => views.closeViewTab(viewId)}>{t_i18n('Close tab')}</MenuItem>
        </>
      )}
      {view && canManage && (
        <MenuItem
          // The color of the errors of the design system: a deletion cannot be undone
          style={{ color: DESTRUCTIVE_COLOR }}
          startIcon={<DeleteOutlined fontSize="small" style={{ color: DESTRUCTIVE_COLOR }} />}
          onSelect={() => views.openDialog({ type: 'delete', viewId })}
        >
          {t_i18n('Delete view')}
        </MenuItem>
      )}
    </>
  );
};

/**
 * The ⌄ of a tab, part of the tab: the actions on its view, without having to open it first. It is shown when the tab is hovered,
 * focused or open, and its place is kept when it is not, so that the tabs do not move. It is a part of the tab, not a button
 * of its own, so a click on it opens the menu and not the view (the menu is also opened with the arrow down on the tab).
 */
const DataTableViewActionsMenu = ({ views, viewId, isShown, isOpen, onOpenChange }: {
  views: DataTableViewsController;
  viewId: string;
  isShown: boolean;
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  // The menu is in the tree of the tab, whatever its place in the page: what happens in it is not what happens on the tab
  const keepInMenu = (event: React.SyntheticEvent) => event.stopPropagation();
  // The menu opens under the ⌄, which is at the end of the tab: it is moved to the left edge of the tab instead
  const chevronRef = useRef<HTMLSpanElement>(null);
  const [alignOffset, setAlignOffset] = useState(0);
  useLayoutEffect(() => {
    const chevron = chevronRef.current;
    const tab = chevron?.closest('[role="tab"]');
    if (isOpen && chevron && tab) setAlignOffset(tab.getBoundingClientRect().left - chevron.getBoundingClientRect().left);
  }, [isOpen]);
  return (
    <Menu modal={false} open={isOpen} onOpenChange={onOpenChange}>
      <MenuTrigger asChild>
        <span
          ref={chevronRef}
          role="button"
          tabIndex={-1}
          aria-label={t_i18n('View actions')}
          title={t_i18n('View actions')}
          onClick={keepInMenu}
          onDoubleClick={keepInMenu}
          onKeyDown={keepInMenu}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            alignSelf: 'center',
            flexShrink: 0,
            marginLeft: theme.spacing(0.5),
            borderRadius: theme.shape.borderRadius,
            backgroundColor: isOpen ? theme.palette.action?.selected : undefined,
            opacity: isShown ? 1 : 0,
            transition: 'opacity 120ms',
          }}
        >
          <KeyboardArrowDownOutlined fontSize="small" />
        </span>
      </MenuTrigger>
      <MenuContent
        align="start"
        alignOffset={alignOffset}
        onClick={keepInMenu}
        onDoubleClick={keepInMenu}
        onKeyDown={keepInMenu}
        onMouseDown={keepInMenu}
        onPointerDown={keepInMenu}
      >
        <ViewActionItems views={views} viewId={viewId} />
      </MenuContent>
    </Menu>
  );
};

/** A tab with the ⌄ of its actions inside, which shows when the tab is hovered, focused or open (and always on the open view). */
const ViewTab = ({ views, viewId, children, title, icon }: {
  views: DataTableViewsController;
  viewId: string;
  children: React.ReactNode;
  title: string;
  icon?: React.ReactNode;
}) => {
  const [isHovered, setIsHovered] = useState(false);
  const [hasFocus, setHasFocus] = useState(false);
  const [isMenuOpen, setIsMenuOpen] = useState(false);
  const view = views.views?.find(({ id }) => id === viewId);
  const hasActions = hasViewActions(views, viewId);
  return (
    <div
      // Every box around a tab can shrink with it (a flex item does not go below its content otherwise)
      style={{ display: 'inline-flex', alignItems: 'center', minWidth: 0 }}
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
      onFocus={() => setHasFocus(true)}
      onBlur={() => setHasFocus(false)}
    >
      <TabsTrigger
        value={viewId}
        title={title}
        icon={icon}
        // Every tab is a stop of the Tab key (only the open one is, by default: the arrows move between the others). A tab opens
        // its view on Enter, Space or a click, not when it is reached.
        tabIndex={0}
        style={{ minWidth: TAB_MIN_WIDTH }}
        // A tab opens on mouse down, which the drag of the tabs cancels to tell a click from a drag: it opens on click too
        onClick={() => views.openView(viewId)}
        onDoubleClick={() => view && views.canManage(view) && views.startRename(viewId)}
        aria-keyshortcuts="Alt+Shift+ArrowLeft Alt+Shift+ArrowRight"
        onKeyDown={(event) => {
          if (event.key === 'ArrowDown' && hasActions) {
            event.preventDefault();
            setIsMenuOpen(true);
          }
          // The tabs are moved with the keyboard too: Alt + Shift + the arrows, one place at a time
          if (event.altKey && event.shiftKey && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) {
            event.preventDefault();
            const tab = event.currentTarget;
            views.moveTabBy(viewId, event.key === 'ArrowLeft' ? -1 : 1);
            // The tab can be moved in the page when the row is drawn again: it keeps the focus, to be moved again
            requestAnimationFrame(() => tab.focus());
          }
        }}
      >
        {children}
        {hasActions && (
          <DataTableViewActionsMenu
            views={views}
            viewId={viewId}
            isShown={isHovered || hasFocus || isMenuOpen || viewId === views.activeViewId}
            isOpen={isMenuOpen}
            onOpenChange={setIsMenuOpen}
          />
        )}
      </TabsTrigger>
    </div>
  );
};

/**
 * A view of the menu of all the views: a click opens it, a view the user manages can be deleted from its row, with its trash (shown on
 * the row under the mouse or the keyboard) or with the Delete key. The trash is not an item of the menu: the events of its pointer
 * do not reach the row, which would open the view.
 */
const ViewMenuRow = ({ view, isActive, isShared: isViewShared, onOpen, onDelete }: {
  view: DataTableViewNode;
  /** The view that is open: the only one that is ticked (the tabs tell which other views are open). */
  isActive: boolean;
  isShared: boolean;
  onOpen: () => void;
  onDelete?: () => void;
}) => {
  const { t_i18n } = useFormatter();
  const [isShown, setIsShown] = useState(false);
  const keepInRow = (event: React.SyntheticEvent) => event.stopPropagation();
  return (
    <MenuItem
      selected={isActive}
      onSelect={onOpen}
      onMouseEnter={() => setIsShown(true)}
      onMouseLeave={() => setIsShown(false)}
      onFocus={() => setIsShown(true)}
      onBlur={() => setIsShown(false)}
      onKeyDown={(event) => {
        if (onDelete && event.key === 'Delete') {
          event.preventDefault();
          onDelete();
        }
      }}
    >
      <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: TAB_NAME_MAX_WIDTH }}>{view.name}</span>
          {isViewShared && <GroupOutlined fontSize="inherit" aria-label={t_i18n('Shared')} titleAccess={t_i18n('Shared')} />}
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          {onDelete && (
            <span
              role="button"
              tabIndex={-1}
              aria-label={t_i18n('Delete view')}
              title={t_i18n('Delete view')}
              onClick={(event) => {
                keepInRow(event);
                onDelete();
              }}
              onPointerDown={keepInRow}
              onPointerUp={keepInRow}
              onKeyDown={keepInRow}
              // Its place is kept when it is not shown, so that the names do not move
              style={{ display: 'inline-flex', color: DESTRUCTIVE_COLOR, opacity: isShown ? 1 : 0, transition: 'opacity 120ms' }}
            >
              <DeleteOutlined fontSize="small" />
            </span>
          )}
        </span>
      </span>
    </MenuItem>
  );
};

/**
 * All the views of the list: the ones of the user and the ones shared with the user (shown with the icon of the shared views, as
 * in the tabs), then the saved filters of the list. The view that is open is ticked. A view whose tab was closed is found here,
 * and opens as a tab again.
 */
const DataTableViewsMenu = ({ views, savedFilters, onDelete }: {
  views: DataTableViewsController;
  savedFilters: SavedFilterNode[];
  onDelete: (viewId: string) => void;
}) => {
  const { t_i18n } = useFormatter();
  const { me } = useAuth();
  const { mine, shared } = buildViewOptions(views.views ?? [], me.id);
  const renderView = (view: DataTableViewNode) => (
    <ViewMenuRow
      key={view.id}
      view={view}
      isActive={view.id === views.activeViewId}
      isShared={isShared(view, me.id)}
      onOpen={() => views.openView(view.id)}
      onDelete={views.canManage(view) ? () => onDelete(view.id) : undefined}
    />
  );
  return (
    <>
      {/* The views of the user come first, without a title: the ones shared with the user are under theirs */}
      {mine.map(renderView)}
      {shared.length > 0 && <MenuLabel>{t_i18n('Shared with me')}</MenuLabel>}
      {shared.map(renderView)}
      <DataTableSavedFiltersMenuItems savedFilters={savedFilters} />
    </>
  );
};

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
