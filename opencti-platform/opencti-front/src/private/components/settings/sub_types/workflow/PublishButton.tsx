import React, { useEffect, useRef, useState } from 'react';
import { ButtonGroup, ClickAwayListener, DialogActions, Grow, MenuItem, MenuList, Paper, Popper, Tooltip } from '@mui/material';
import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import CircleIcon from '@mui/icons-material/Circle';
import ArrowDropDownIcon from '@mui/icons-material/ArrowDropDown';
import { useFormatter } from '../../../../../components/i18n';
import RestoreConfirmDialog from './RestoreConfirmDialog';

interface ValidationError {
  type: string;
  message: string;
  path?: Array<{ id: string; entity_type: string }> | null;
}

const BUTTON_WIDTH = 120;

interface ValidationStatus {
  hasUnpublishedChanges: boolean;
  validationErrors: ValidationError[];
}

interface PublishButtonProps {
  validationStatus: ValidationStatus | null;
  onPublish: () => void;
  onReset: () => void;
  onRestore: () => void;
  hasPublishedVersion: boolean;
  disabled?: boolean;
  /** Layer of the dropdown when the editor is laid over the page (full screen). */
  popupZIndex?: number;
}

const PublishButton = ({
  validationStatus,
  onPublish,
  onReset,
  onRestore,
  hasPublishedVersion,
  disabled,
  popupZIndex,
}: PublishButtonProps) => {
  const { t_i18n } = useFormatter();
  const anchorRef = useRef<HTMLDivElement>(null);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [restoreConfirmOpen, setRestoreConfirmOpen] = useState(false);

  const handleToggle = () => setDropdownOpen((prev) => !prev);

  // Escape closes the open menu first, wherever the focus is, and marks the key
  // handled so the full screen overlay stays open. Capture phase: runs before
  // the full screen listener on document.
  useEffect(() => {
    if (!dropdownOpen) return undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setDropdownOpen(false);
      }
    };
    document.addEventListener('keydown', onKeyDown, true);
    return () => document.removeEventListener('keydown', onKeyDown, true);
  }, [dropdownOpen]);

  const handleClose = (event: Event) => {
    if (anchorRef.current?.contains(event.target as HTMLElement)) return;
    setDropdownOpen(false);
  };

  const handleResetClick = () => {
    setDropdownOpen(false);
    setConfirmOpen(true);
  };

  const handleConfirmReset = () => {
    setConfirmOpen(false);
    onReset();
  };

  const handleRestoreClick = () => {
    setDropdownOpen(false);
    setRestoreConfirmOpen(true);
  };

  const handleConfirmRestore = () => {
    setRestoreConfirmOpen(false);
    onRestore();
  };

  if (!validationStatus) {
    return null;
  }

  const { hasUnpublishedChanges, validationErrors } = validationStatus;

  let mainButtonTooltip: React.ReactNode;
  let mainButtonIcon: React.ReactNode;
  let mainButtonDisabled: boolean;
  let mainButtonOnClick: (() => void) | undefined;

  if (!hasUnpublishedChanges && validationErrors.length === 0) {
    mainButtonTooltip = t_i18n('Workflow is published');
    mainButtonIcon = <CircleIcon color="success" />;
    mainButtonDisabled = true;
    mainButtonOnClick = undefined;
  } else if (hasUnpublishedChanges && validationErrors.length > 0) {
    mainButtonTooltip = (
      <>
        {t_i18n('Click to see validation errors')}
        <ul data-testid="workflow-publish-errors" style={{ margin: '4px 0 0', paddingLeft: 16 }}>
          {validationErrors.map((error, index) => (
            <li key={`${error.type}-${index}`}>{error.message}</li>
          ))}
        </ul>
      </>
    );
    mainButtonIcon = <CircleIcon color="error" />;
    mainButtonDisabled = disabled ?? false;
    mainButtonOnClick = onPublish;
  } else {
    mainButtonTooltip = t_i18n('Click to publish this workflow version');
    mainButtonIcon = <CircleIcon color="warning" />;
    mainButtonDisabled = disabled ?? false;
    mainButtonOnClick = onPublish;
  }

  return (
    <>
      <Tooltip title={mainButtonTooltip} placement="top">
        <ButtonGroup ref={anchorRef} sx={{ display: 'flex', backgroundColor: 'background.paper', borderRadius: '4px' }}>
          <Button
            data-testid="workflow-publish-button"
            startIcon={mainButtonIcon}
            variant="secondary"
            onClick={mainButtonOnClick}
            disabled={mainButtonDisabled}
            sx={{ width: BUTTON_WIDTH, borderRadius: '4px 0 0 4px' }}
          >
            {!hasUnpublishedChanges && validationErrors.length === 0 ? t_i18n('Published') : t_i18n('Publish')}
          </Button>
          <Button
            data-testid="workflow-publish-dropdown-toggle"
            variant="secondary"
            onClick={handleToggle}
            sx={{ minWidth: '32px', px: 0, borderRadius: '0 4px 4px 0' }}
            aria-controls={dropdownOpen ? 'workflow-action-menu' : undefined}
            aria-expanded={dropdownOpen ? 'true' : undefined}
            aria-label={t_i18n('More workflow options')}
            aria-haspopup="menu"
          >
            <ArrowDropDownIcon fontSize="small" />
          </Button>
        </ButtonGroup>
      </Tooltip>
      <Popper
        sx={{ zIndex: popupZIndex ?? 1 }}
        open={dropdownOpen}
        anchorEl={anchorRef.current}
        role={undefined}
        transition
        disablePortal
      >
        {({ TransitionProps, placement }) => (
          <Grow
            {...TransitionProps}
            style={{ transformOrigin: placement === 'bottom' ? 'center top' : 'center bottom' }}
          >
            <Paper>
              <ClickAwayListener onClickAway={handleClose}>
                <MenuList
                  id="workflow-action-menu"
                  autoFocusItem
                >
                  <MenuItem data-testid="workflow-restore-published-menu-item" onClick={handleRestoreClick} disabled={!hasUnpublishedChanges || !hasPublishedVersion}>
                    {t_i18n('Restore published version')}
                  </MenuItem>
                  <MenuItem data-testid="workflow-reset-menu-item" onClick={handleResetClick}>
                    {t_i18n('Reset workflow')}
                  </MenuItem>
                </MenuList>
              </ClickAwayListener>
            </Paper>
          </Grow>
        )}
      </Popper>
      <Dialog
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title={t_i18n('Reset workflow')}
        size="small"
      >
        {t_i18n('This will clear the draft workflow and keep the published workflow unchanged. Are you sure you want to start from scratch?')}
        <DialogActions>
          <Button variant="secondary" onClick={() => setConfirmOpen(false)}>
            {t_i18n('Cancel')}
          </Button>
          <Button data-testid="workflow-reset-confirm-button" intent="destructive" onClick={handleConfirmReset}>
            {t_i18n('Reset')}
          </Button>
        </DialogActions>
      </Dialog>
      <RestoreConfirmDialog
        open={restoreConfirmOpen}
        onClose={() => setRestoreConfirmOpen(false)}
        onConfirm={handleConfirmRestore}
      />
    </>
  );
};

export default PublishButton;
