import React, { useState } from 'react';
import { TabsTrigger } from '@filigran/design-system';
import type { DataTableViewsController } from '../../state/useDataTableViewsController';
import DataTableViewActionsMenu from './DataTableViewActionsMenu';
import { hasViewActions, TAB_MIN_WIDTH } from './tabsConstants';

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

export default ViewTab;
