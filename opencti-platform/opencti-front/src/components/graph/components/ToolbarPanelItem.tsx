import React, { ReactNode, SyntheticEvent, useRef, useState } from 'react';
import Popover from '@mui/material/Popover';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../Theme';
import GraphToolbarItem from './GraphToolbarItem';
import { focusableFields } from './GraphToolbarMoreActions';
import { RenderFunction } from './ToolbarParts';

interface ToolbarPanelItemProps {
  label: string;
  icon: ReactNode;
  shortcut?: string;
  description?: string;
  disabledReason?: string;
  badge?: number;
  panel: () => ReactNode;
}

/**
 * A toolbar button opening a floating panel above itself.
 * The panel is portalled out of the row, and the keys typed in it stop there: the roving focus of the row never sees them.
 * It traps no focus and locks no scroll. Escape closes it, unless a field inside took the key (a combobox closing its list),
 * and gives the focus back to the button.
 */
const ToolbarPanelItem = ({ label, icon, shortcut, description, disabledReason, badge, panel }: ToolbarPanelItemProps) => {
  const theme = useTheme<Theme>();
  const buttonRef = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const shown = open && !disabledReason;

  const close = (event: SyntheticEvent | object, reason: 'backdropClick' | 'escapeKeyDown') => {
    if (reason === 'escapeKeyDown' && (event as SyntheticEvent).defaultPrevented) return;
    setOpen(false);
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
        onClick={() => setOpen(true)}
      />
      {/* FDS-WORKAROUND #24: the library has no popover yet - see fds-migration/LIBRARY-FEEDBACK.md #24 */}
      <Popover
        open={shown}
        anchorEl={() => buttonRef.current}
        anchorOrigin={{ vertical: 'top', horizontal: 'center' }}
        transformOrigin={{ vertical: 'bottom', horizontal: 'center' }}
        onClose={close}
        disableEnforceFocus
        disableRestoreFocus
        disableScrollLock
        onKeyDown={(event) => event.stopPropagation()}
        slotProps={{
          paper: { role: 'dialog', 'aria-label': label, style: { padding: theme.spacing(1.5) } },
          // Opened, the panel takes the focus; once drawn, it goes on to the first field. Not sooner: MUI keeps the
          // panel hidden from assistive technologies until then, and a hidden field is no focus target.
          transition: { onEntered: (node: HTMLElement) => focusableFields(node)[0]?.focus() },
        }}
      >
        <RenderFunction render={panel} />
      </Popover>
    </>
  );
};

export default ToolbarPanelItem;
