import React, { ReactElement, useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import Snackbar, { SnackbarCloseReason } from '@mui/material/Snackbar';
import Alert from '@mui/material/Alert';
import { LogoXtmOneIcon } from 'filigran-icon';
import { useTheme } from '@mui/material/styles';
import { Formik, Form } from 'formik';
import Button from '@common/button/Button';
import FiligranIcon from '@components/common/FiligranIcon';
import { MESSAGING$ } from '../relay/environment';
import { useFormatter } from './i18n';
import type { Theme } from './Theme';
import RequestAccessDialog from './RequestAccessDialog';
import useHelper from '../utils/hooks/useHelper';
import useEnterpriseEdition from '../utils/hooks/useEnterpriseEdition';
import useTopModalPortalHost from '../utils/hooks/useTopModalPortalHost';

type FullError = {
  message?: string;
  extensions?: {
    code?: string;
    data?: {
      http_status?: number;
      genre?: string;
      entityIds?: string[];
    };
    stacktrace?: string[];
  };
};

const Message = () => {
  const [open, setOpen] = useState(false);
  const [type, setType] = useState('message');
  const [text, setText] = useState<string | ReactElement>('');
  const [_, setError] = useState(false);
  const [fullError, setFullError] = useState<FullError | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  let isEnterpriseEdition = false;
  let isRequestAccessFeatureEnabled = false;

  try {
    // if you move anything oustide of this try/catch, please check that /public/graphql is still working.
    isEnterpriseEdition = useEnterpriseEdition();
    const { isRequestAccessEnabled } = useHelper();
    isRequestAccessFeatureEnabled = isRequestAccessEnabled() && isEnterpriseEdition;
  } catch (_e) {
    // When called being unauthenticated there is no useAuth()
  }

  const { t_i18n } = useFormatter();
  const theme = useTheme<Theme>();
  // Rendered where it stays reachable by keyboard and announced while a drawer or dialog is open.
  const { host: messageHost, place: placeMessageHost } = useTopModalPortalHost(open);

  useEffect(() => {
    const subscription = MESSAGING$.messages.subscribe({
      next: (messages) => {
        if (messages && messages.length > 0 && messages[0]) {
          const firstMessage = messages[0] as { text: string | ReactElement; type: string; fullError: FullError | null };
          const textPart = firstMessage.text;
          const translatedText = (typeof textPart === 'string' || textPart instanceof String)
            ? t_i18n(textPart)
            : textPart;
          const firstMessageError = firstMessage.type === 'error';
          // Before the snackbar mounts, so it enters where it will stay.
          placeMessageHost();
          setOpen(true);
          setFullError(firstMessage.fullError || null);
          setError(firstMessageError);
          setText(translatedText);
          setType(firstMessage.type);
        }
      },
    });
    return () => {
      subscription.unsubscribe();
    };
  }, [placeMessageHost]);

  const handleCloseMessage = (reason?: SnackbarCloseReason) => {
    if (reason === 'clickaway') return;
    setOpen(false);
  };

  const handleDialogClose = () => {
    setDialogOpen(false);
  };

  const handleDialogOpen = () => {
    if (!isEnterpriseEdition) {
      setText(t_i18n('You need to enable EE License to use this feature'));
      return;
    }
    setDialogOpen(true);
    setOpen(false);
  };

  const entityIds = fullError?.extensions?.data?.entityIds || [];
  // Not "Close": inside a drawer or dialog, the message must not take the name of their own close button.
  const closeText = t_i18n('Dismiss');

  const displayAlert = () => {
    if (isRequestAccessFeatureEnabled && fullError?.extensions?.code === 'ACCESS_REQUIRED') {
      return (
        <Alert
          severity="error"
          style={{ display: 'flex', alignItems: 'center' }}
          onClose={() => handleCloseMessage()}
          closeText={closeText}
        >
          <div style={{ display: 'flex', alignItems: 'center' }}>
            {text}
            <Formik initialValues={{}} onSubmit={() => {}}>
              <Form>
                <Button
                  variant="tertiary"
                  size="small"
                  intent="destructive"
                  sx={{ marginLeft: 2 }}
                  onClick={handleDialogOpen}
                >
                  {t_i18n('Request Access')}
                </Button>
              </Form>
            </Formik>
          </div>
        </Alert>
      );
    }
    switch (type) {
      case 'error':
        return (
          <Alert severity="error" onClose={() => handleCloseMessage()} closeText={closeText}>
            {text}
          </Alert>
        );
      case 'warning':
        return (
          <Alert severity="warning" onClose={() => handleCloseMessage()} closeText={closeText}>
            {text}
          </Alert>
        );
      case 'nlq':
        return (
          <Alert
            icon={<FiligranIcon icon={LogoXtmOneIcon} size="small" style={{ color: theme.palette.ai.main }} />}
            style={{
              backgroundColor: theme.palette.ai.background,
              color: theme.palette.ai.light,
            }}
            onClose={() => handleCloseMessage()}
            closeText={closeText}
          >
            {text}
          </Alert>
        );
      case 'message':
        return (
          <Alert severity="success" onClose={() => handleCloseMessage()} closeText={closeText}>
            {text}
          </Alert>
        );
      default:
        return (
          <Alert severity="success" onClose={() => handleCloseMessage()} closeText={closeText}>
            {text}
          </Alert>
        );
    }
  };

  return (
    <>
      {createPortal(
        <Snackbar
          anchorOrigin={{ vertical: 'top', horizontal: 'center' }}
          open={open}
          onClose={(__, reason) => handleCloseMessage(reason)}
          autoHideDuration={type === 'message' ? 4000 : 8000}
        >
          {displayAlert()}
        </Snackbar>,
        messageHost,
      )}
      {isRequestAccessFeatureEnabled && (
        <RequestAccessDialog
          open={dialogOpen}
          onClose={handleDialogClose}
          entitiesIds={entityIds}
        />
      )}
    </>
  );
};

export default Message;
