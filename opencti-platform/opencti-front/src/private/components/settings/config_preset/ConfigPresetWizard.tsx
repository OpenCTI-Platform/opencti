import React, { FunctionComponent, ReactNode, useCallback, useRef } from 'react';
import { graphql } from 'react-relay';
import { CloseOutlined } from '@mui/icons-material';
import IconButton from '@common/button/IconButton';
import Dialog from '@common/dialog/Dialog';
import { useFormatter } from '../../../../components/i18n';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import ConfigPresetImportWizard from './import/ConfigPresetImportWizard';

const configPresetWizardSkipMutation = graphql`
  mutation ConfigPresetWizardSkipMutation($input: [EditInput]!) {
    meEdit(input: $input) {
      id
      bootstrap_wizard_skipped
    }
  }
`;

interface ConfigPresetWizardProps {
  // auto: opened by itself at the login, Skip is stored on the user. manual: opened from Settings, nothing is stored.
  mode: 'auto' | 'manual';
  onClose: () => void;
  // The current step; the import wizard when absent
  children?: ReactNode;
}

// Skip and X are the same: in auto mode the skip is stored on the user so that the wizard does not open by itself again.
// On the result of an import, X is the Close of the step: it ends the import, which the next opening would show again otherwise.
// Escape and a click outside the dialog are the X too: nothing is lost, the selection and a running import are kept in the session.
const ConfigPresetWizard: FunctionComponent<ConfigPresetWizardProps> = ({ mode, onClose, children }) => {
  const { t_i18n } = useFormatter();
  const [commitSkip] = useApiMutation(configPresetWizardSkipMutation);
  // The close of the current step, when the step has one of its own
  const stepCloseRef = useRef<(() => void) | null>(null);
  const handleStepCloseChange = useCallback((close: (() => void) | null) => {
    stepCloseRef.current = close;
  }, []);
  const handleSkip = () => {
    if (stepCloseRef.current) {
      stepCloseRef.current();
      return;
    }
    if (mode === 'auto') {
      // The global error toast is the notification when the write fails: the dialog closes anyway
      commitSkip({ variables: { input: { key: 'bootstrap_wizard_skipped', value: [true] } }, onError: () => undefined });
    }
    onClose();
  };
  const handleDialogClose = (event: { defaultPrevented?: boolean }, reason: 'backdropClick' | 'escapeKeyDown') => {
    // An Escape that a part of the step took already (a select closing its options, which bubbles here through its portal) is not for the dialog
    if (reason === 'escapeKeyDown' && event.defaultPrevented) {
      return;
    }
    handleSkip();
  };
  return (
    <Dialog
      open
      onClose={handleDialogClose}
      size="large"
      title={(
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span>{t_i18n('Quick Start - Platform Setup')}</span>
          <IconButton aria-label={t_i18n('Close')} onClick={handleSkip}>
            <CloseOutlined fontSize="medium" />
          </IconButton>
        </div>
      )}
    >
      {children ?? <ConfigPresetImportWizard onFinish={onClose} onStepCloseChange={handleStepCloseChange} />}
    </Dialog>
  );
};

export default ConfigPresetWizard;
