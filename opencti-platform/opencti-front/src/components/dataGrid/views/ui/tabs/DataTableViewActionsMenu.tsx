import React, { useLayoutEffect, useRef, useState } from 'react';
import { Menu, MenuContent, MenuTrigger } from '@filigran/design-system';
import { KeyboardArrowDownOutlined } from '@mui/icons-material';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../../Theme';
import { useFormatter } from '../../../../i18n';
import type { DataTableViewsController } from '../../state/useDataTableViewsController';
import ViewActionItems from './ViewActionItems';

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

export default DataTableViewActionsMenu;
