import React, { FunctionComponent, ReactNode, useCallback, useRef } from 'react';
import { CloseOutlined } from '@mui/icons-material';
import IconButton from '@common/button/IconButton';
import Dialog from '@common/dialog/Dialog';
import { useFormatter } from '../../../../components/i18n';
import ConfigPresetImportWizard from './import/ConfigPresetImportWizard';

interface ConfigPresetWizardProps {
  // The dialog is closed before the end: X, Escape or a click outside it
  onClose: () => void;
  // A finished import is closed (the Close of its result, or the X on it); onClose when absent
  onFinish?: () => void;
  // The current step; the import wizard when absent
  children?: ReactNode;
}

// X, Escape and a click outside the dialog close it: nothing is lost, the selection and a running import are kept in the session.
// On the result of an import, they are the Close of the step: they end the import, which the next opening would show again otherwise.
// Nothing is stored on the user here: the bootstrap wizard leaves a toast to resume it, and only the X of the toast stores the skip.
const ConfigPresetWizard: FunctionComponent<ConfigPresetWizardProps> = ({ onClose, onFinish, children }) => {
  const { t_i18n } = useFormatter();
  // The close of the current step, when the step has one of its own
  const stepCloseRef = useRef<(() => void) | null>(null);
  const handleStepCloseChange = useCallback((close: (() => void) | null) => {
    stepCloseRef.current = close;
  }, []);
  const handleClose = () => {
    if (stepCloseRef.current) {
      stepCloseRef.current();
      return;
    }
    onClose();
  };
  const handleDialogClose = (event: { defaultPrevented?: boolean }, reason: 'backdropClick' | 'escapeKeyDown') => {
    // An Escape that a part of the step took already (a select closing its options, which bubbles here through its portal) is not for the dialog
    if (reason === 'escapeKeyDown' && event.defaultPrevented) {
      return;
    }
    handleClose();
  };
  return (
    <Dialog
      open
      onClose={handleDialogClose}
      size="large"
      title={(
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span>{t_i18n('Quick Start - Platform Setup')}</span>
          <IconButton aria-label={t_i18n('Close')} onClick={handleClose}>
            <CloseOutlined fontSize="medium" />
          </IconButton>
        </div>
      )}
    >
      {children ?? <ConfigPresetImportWizard onFinish={onFinish ?? onClose} onStepCloseChange={handleStepCloseChange} />}
    </Dialog>
  );
};

export default ConfigPresetWizard;
