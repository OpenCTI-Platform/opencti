import React, { ReactNode, SyntheticEvent, useLayoutEffect, useRef, useState } from 'react';
import Popover from '@mui/material/Popover';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../Theme';
import GraphToolbarItem from './GraphToolbarItem';
import { RenderFunction } from './ToolbarParts';
import { initialField } from '../utils/toolbarFields';

const PANEL_GAP = 8;

interface ToolbarPanelItemProps {
  label: string;
  icon: ReactNode;
  shortcut?: string;
  description?: string;
  disabledReason?: string;
  badge?: number;
  panel: () => ReactNode;
  /** Held by the toolbar, which keeps the action in the row while its panel is open. */
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/**
 * A toolbar button opening a floating panel above itself.
 * The panel is portalled out of the row, and the keys typed in it stop there: the roving focus of the row never sees them.
 * It traps no focus and locks no scroll. Escape closes it, unless a field inside took the key (a combobox closing its list),
 * and gives the focus back to the button.
 * It stays where it opened: a pick in it can move the button along the row (a note or a badge comes or goes).
 */
const ToolbarPanelItem = ({ label, icon, shortcut, description, disabledReason, badge, panel, open, onOpenChange }: ToolbarPanelItemProps) => {
  const theme = useTheme<Theme>();
  const buttonRef = useRef<HTMLButtonElement>(null);
  const shown = open && !disabledReason;
  // Where the button was when the panel opened: MUI places a popover again after every render, and would follow the button.
  // The panel ends a gap above the toolbar, not above the button, which sits inside the toolbar's padding.
  const [anchorPosition, setAnchorPosition] = useState<{ top: number; left: number }>();
  useLayoutEffect(() => {
    const place = () => {
      const button = buttonRef.current;
      if (!button) return;
      const rect = button.getBoundingClientRect();
      const toolbarTop = (button.closest('[role="toolbar"]') ?? button).getBoundingClientRect().top;
      setAnchorPosition({ top: toolbarTop - PANEL_GAP, left: rect.left + rect.width / 2 });
    };
    if (!shown) return undefined;
    place();
    // A resized window moves the row: the panel goes back above its button.
    window.addEventListener('resize', place);
    return () => window.removeEventListener('resize', place);
  }, [shown]);

  const close = (event: SyntheticEvent | object, reason: 'backdropClick' | 'escapeKeyDown') => {
    if (reason === 'escapeKeyDown' && (event as SyntheticEvent).defaultPrevented) return;
    onOpenChange(false);
    // The button the panel opened from may have been drawn again since (its badge came or went): MUI would focus the old one.
    buttonRef.current?.focus();
  };

  return (
    <>
      <GraphToolbarItem
        title={label}
        Icon={icon}
        shortcut={shortcut}
        description={description}
        disabledReason={disabledReason}
        badge={badge}
        expanded={shown}
        buttonRef={buttonRef}
        onClick={() => onOpenChange(true)}
      />
      {/* FDS-WORKAROUND #24: the library has no popover yet - see fds-migration/LIBRARY-FEEDBACK.md #24 */}
      <Popover
        open={shown && !!anchorPosition}
        anchorReference="anchorPosition"
        anchorPosition={anchorPosition}
        transformOrigin={{ vertical: 'bottom', horizontal: 'center' }}
        onClose={close}
        disableEnforceFocus
        disableRestoreFocus
        disableScrollLock
        onKeyDown={(event) => event.stopPropagation()}
        slotProps={{
          paper: { role: 'dialog', 'aria-label': label, style: { padding: theme.spacing(1.5) } },
          // Opened, the panel takes the focus; once drawn, it goes on to the field the panel marks, or its first one.
          // Not sooner: MUI keeps the panel hidden from assistive technologies until then, and a hidden field is no focus target.
          transition: { onEntered: (node: HTMLElement) => initialField(node)?.focus() },
        }}
      >
        <RenderFunction render={panel} />
      </Popover>
    </>
  );
};

export default ToolbarPanelItem;
