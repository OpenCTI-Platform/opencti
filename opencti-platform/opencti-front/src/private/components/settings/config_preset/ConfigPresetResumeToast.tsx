import React, { FunctionComponent, useRef } from 'react';
import { graphql } from 'react-relay';
import { Icon, Snackbar, SnackbarProvider, SnackbarViewport } from '@filigran/design-system';
import Button from '@common/button/Button';
import IconButton from '@common/button/IconButton';
import { useTheme } from '@mui/material/styles';
import { useFormatter } from '../../../../components/i18n';
import type { Theme } from '../../../../components/Theme';
import useApiMutation from '../../../../utils/hooks/useApiMutation';

const configPresetResumeToastSkipMutation = graphql`
  mutation ConfigPresetResumeToastSkipMutation($input: [EditInput]!) {
    meEdit(input: $input) {
      id
      bootstrap_wizard_skipped
    }
  }
`;

interface ConfigPresetResumeToastProps {
  // Resume set up: the wizard opens again
  onResume: () => void;
  // The X of the toast: the skip is stored, the wizard no longer opens by itself
  onDismissed: () => void;
}

// What stays once the bootstrap wizard is closed before the platform is set up: a stray click outside the dialog no longer dismisses the
// wizard for good. Only the X of this toast does, and the skip is stored on the user. The toast stays until it is used.
const ConfigPresetResumeToast: FunctionComponent<ConfigPresetResumeToastProps> = ({ onResume, onDismissed }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  const [commitSkip] = useApiMutation(configPresetResumeToastSkipMutation);
  // The controls of the toast close it too (it is a toast action): the close that follows a click is not a second answer
  const isAnswered = useRef(false);
  // Radix closes the toast right after an Escape (the toast is controlled, its onOpenChange is called at once): that close is not a dismissal
  const isClosedByEscape = useRef(false);
  const handleResume = () => {
    isAnswered.current = true;
    onResume();
  };
  const handleDismiss = () => {
    if (isAnswered.current) {
      return;
    }
    isAnswered.current = true;
    // The global error toast is the notification when the write fails: the toast goes anyway
    commitSkip({ variables: { input: { key: 'bootstrap_wizard_skipped', value: [true] } }, onError: () => undefined });
    onDismissed();
  };
  return (
    <SnackbarProvider duration={Infinity}>
      <Snackbar
        open
        // A swipe on the toast: a dismissal, as its X
        onOpenChange={(open) => {
          if (open) {
            return;
          }
          if (isClosedByEscape.current) {
            isClosedByEscape.current = false;
            return;
          }
          handleDismiss();
        }}
        // Radix closes a toast on an Escape pressed anywhere on the page, the one that closes a dialog or a menu included: the toast stays
        // up across the platform, so that Escape would store the skip. Its close is ignored instead, and the Escape is not marked as
        // handled (no preventDefault): the rest of the page (the graph, a dialog) still gets it. Only its X and a swipe dismiss it
        onEscapeKeyDown={() => {
          isClosedByEscape.current = true;
        }}
        severity="warning"
        title={t_i18n('Finish setting up your platform.')}
        description={t_i18n('Reopen the guided set up anytime from here. If you dismiss this, you can set up configuration manually.')}
        action={(
          // The whole box is the action of the toast, a click on it closes the toast: a click between the two buttons answers nothing
          <div
            data-testid="config-preset-resume-toast-actions"
            role="presentation"
            style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}
            onClick={(event) => {
              if (event.target === event.currentTarget) {
                event.preventDefault();
              }
            }}
          >
            <Button size="small" onClick={handleResume}>{t_i18n('Resume set up')}</Button>
            {/* FDS-WORKAROUND #100: the close control of a Snackbar is grey, the X of the product is blue — see fds-migration/LIBRARY-FEEDBACK.md #100 */}
            <IconButton aria-label={t_i18n('Close')} onClick={handleDismiss}>
              <Icon name="x" size={16} />
            </IconButton>
          </div>
        )}
        actionAltText={t_i18n('Resume set up')}
        closable={false}
      />
      {/* At the top of the page, in its middle, as the messages of the platform; as wide as its message, so that the English one
          holds on one line, and never wider than the window */}
      <SnackbarViewport
        style={{ left: '50%', right: 'auto', transform: 'translateX(-50%)', zIndex: 1300, width: 'max-content', maxWidth: 'calc(100vw - 48px)' }}
      />
    </SnackbarProvider>
  );
};

export default ConfigPresetResumeToast;
