import React, { Suspense } from 'react';
import { Field, Form, Formik, useFormikContext } from 'formik';
import * as Yup from 'yup';
import { graphql, useFragment, useLazyLoadQuery } from 'react-relay';
import Grid from '@mui/material/Grid';
import { Alert } from '@filigran/design-system';
import SwitchField from '../../../../components/fields/SwitchField';
import TextField from '../../../../components/TextField';
import { useFormatter } from '../../../../components/i18n';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useHelper from '../../../../utils/hooks/useHelper';
import useEnterpriseEdition from '../../../../utils/hooks/useEnterpriseEdition';
import Card from '../../../../components/common/card/Card';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import { AuthenticationGlobalSettingsQuery } from './__generated__/AuthenticationGlobalSettingsQuery.graphql';
import { formatConfigDuration, formatSessionMaxLifetime } from './sessionMaxLifetimeUtils';
import { AuthenticationGlobalSettingsSessionPresenceMutation } from './__generated__/AuthenticationGlobalSettingsSessionPresenceMutation.graphql';
import { AuthenticationGlobalSettingsSessionPresence_settings$key } from './__generated__/AuthenticationGlobalSettingsSessionPresence_settings.graphql';

const authenticationGlobalSettingsQuery = graphql`
  query AuthenticationGlobalSettingsQuery($withSessionPresence: Boolean!) {
    settings {
      id
      otp_mandatory
      platform_session_max_concurrent
      platform_session_max_lifetime
      platform_login_history_count
    }
    # Not part of the platform settings, and only read while the feature flag is enabled: the field fails otherwise
    sessionPresenceSettings @include(if: $withSessionPresence) {
      ...AuthenticationGlobalSettingsSessionPresence_settings
    }
  }
`;

const authenticationGlobalSettingsMutation = graphql`
  mutation AuthenticationGlobalSettingsMutation($id: ID!, $input: [EditInput]!) {
    settingsEdit(id: $id) {
      fieldPatch(input: $input) {
        id
        otp_mandatory
        platform_session_max_concurrent
        platform_login_history_count
      }
    }
  }
`;

// Not part of the platform settings: read and edited with SETTINGS_SETAUTH, only while the feature flag is enabled
const sessionPresenceSettingsFragment = graphql`
  fragment AuthenticationGlobalSettingsSessionPresence_settings on SessionPresenceSettings {
    enabled
    manager_enabled
    supported
    grace_period
  }
`;

const sessionPresenceSettingsMutation = graphql`
  mutation AuthenticationGlobalSettingsSessionPresenceMutation($input: SessionPresenceSettingsInput!) {
    sessionPresenceSettingsEdit(input: $input) {
      ...AuthenticationGlobalSettingsSessionPresence_settings
    }
  }
`;

const validationSchema = Yup.object().shape({
  otp_mandatory: Yup.boolean(),
  platform_session_max_concurrent: Yup.number().nullable(),
  // Same bounds as the platform (LOGIN_HISTORY_MAX_COUNT)
  platform_login_history_count: Yup.number().integer().min(0).max(50),
});

// The logout when the last tab is closed can be enabled while it cannot apply:
// - the session presence manager, which logs the sessions out, is disabled on every node
// - with sessions held in the memory of each node, several nodes serve the API
const SessionPresenceAlerts = ({ isManagerEnabled, isSupported }: { isManagerEnabled: boolean; isSupported: boolean }) => {
  const { t_i18n } = useFormatter();
  const { values } = useFormikContext<{ enabled: boolean }>();
  if (!values.enabled) {
    return null;
  }
  return (
    <>
      {!isManagerEnabled && (
        <Alert
          severity="warning"
          style={{ marginTop: 20 }}
          title={t_i18n('The session presence manager is disabled on every platform node: no session is logged out when its last tab is closed.')}
        />
      )}
      {!isSupported && (
        <Alert
          severity="warning"
          style={{ marginTop: 20 }}
          title={t_i18n('Several platform nodes serve the API: no session is logged out when its last tab is closed.')}
        />
      )}
    </>
  );
};

const SessionPresenceSettings = ({ data }: { data: AuthenticationGlobalSettingsSessionPresence_settings$key }) => {
  const { t_i18n } = useFormatter();
  const sessionPresenceSettings = useFragment(sessionPresenceSettingsFragment, data);
  const [commitEdit] = useApiMutation<AuthenticationGlobalSettingsSessionPresenceMutation>(sessionPresenceSettingsMutation);

  const handleToggle = (enabled: boolean) => {
    commitEdit({
      variables: { input: { enabled } },
      // The edition returns the settings under its own root field: link them to the one read by the page query
      updater: (store) => {
        const edited = store.getRootField('sessionPresenceSettingsEdit');
        if (edited) store.getRoot().setLinkedRecord(edited, 'sessionPresenceSettings');
      },
    });
  };

  // A form of its own, without a form element: it is rendered inside the form of the platform settings
  return (
    <Formik
      enableReinitialize
      initialValues={{
        enabled: sessionPresenceSettings.enabled,
        // Comes from the platform configuration: only displayed
        grace_period: formatConfigDuration(sessionPresenceSettings.grace_period, t_i18n),
      }}
      onSubmit={() => {}}
    >
      <>
        <Field
          component={SwitchField}
          type="checkbox"
          name="enabled"
          label={t_i18n('Logout when the last tab is closed')}
          containerstyle={{ marginTop: 20 }}
          onChange={(_: string, value: string) => handleToggle(value === 'true')}
          tooltip={t_i18n(
            'When enabled, a session is logged out shortly after its last browser tab has been closed.',
          )}
        />
        {/* The margin stays on a wrapper: a style on the field would move it off the design-system Input */}
        <div style={{ marginTop: 20 }}>
          <Field
            component={TextField}
            variant="outlined"
            name="grace_period"
            label={t_i18n('Grace period before logout')}
            disabled
            fullWidth
            helperText={t_i18n('Set in the platform configuration (app:session_presence:grace_period). Time left after the last tab is closed before its session is logged out: it covers page reloads and short network losses.')}
          />
        </div>
        <SessionPresenceAlerts
          isManagerEnabled={sessionPresenceSettings.manager_enabled}
          isSupported={sessionPresenceSettings.supported}
        />
      </>
    </Formik>
  );
};

const AuthenticationGlobalSettingsContent = () => {
  const { t_i18n } = useFormatter();
  const { isFeatureEnable } = useHelper();
  const isEnterpriseEdition = useEnterpriseEdition();

  const data = useLazyLoadQuery<AuthenticationGlobalSettingsQuery>(
    authenticationGlobalSettingsQuery,
    { withSessionPresence: isFeatureEnable('SESSION_PRESENCE') },
  );
  const { settings, sessionPresenceSettings } = data;

  const [commitField] = useApiMutation(authenticationGlobalSettingsMutation);

  const handleSubmitField = (name: string, value: string | boolean) => {
    validationSchema
      .validateAt(name, { [name]: value })
      .then(() => {
        commitField({
          variables: {
            id: settings.id,
            input: {
              key: name,
              value: value !== '' ? value : '0',
            },
          },
        });
      })
      .catch(() => false);
  };

  const initialValues = {
    otp_mandatory: settings.otp_mandatory ?? false,
    platform_session_max_concurrent: settings.platform_session_max_concurrent ?? 0,
    // Comes from the platform configuration: only displayed
    platform_session_max_lifetime: formatSessionMaxLifetime(settings.platform_session_max_lifetime ?? 0, t_i18n),
    platform_login_history_count: settings.platform_login_history_count ?? 0,
  };

  return (
    <Formik
      enableReinitialize
      initialValues={initialValues}
      validationSchema={validationSchema}
      onSubmit={() => {}}
    >
      <Form>
        <Grid container spacing={3} style={{ marginBottom: 20 }}>
          <Grid size={6}>
            <Card title={t_i18n('Two-factor authentication')}>
              <Field
                component={SwitchField}
                type="checkbox"
                name="otp_mandatory"
                label={t_i18n('Enforce two-factor authentication')}
                onChange={(name: string, value: string) => handleSubmitField(name, value)}
                tooltip={t_i18n(
                  'When enforcing 2FA authentication, all users will be asked to enable 2FA to be able to login in the platform.',
                )}
              />
            </Card>
          </Grid>
          <Grid size={6}>
            <Card title={t_i18n('Sessions')}>
              <Field
                component={TextField}
                type="number"
                variant="outlined"
                min={0}
                name="platform_session_max_concurrent"
                label={t_i18n('Max concurrent sessions (0 equals no maximum)')}
                fullWidth
                onSubmit={(name: string, value: string) => handleSubmitField(name, value !== '' ? value : '0')}
              />
              <Field
                component={TextField}
                variant="outlined"
                name="platform_session_max_lifetime"
                label={t_i18n('Maximum session lifetime')}
                disabled
                fullWidth
                style={{ marginTop: 20 }}
                helperText={t_i18n('Set in the platform configuration (app:session_max_lifetime). When a session reaches it, its user must log in again, even when active.')}
              />
              {sessionPresenceSettings && <SessionPresenceSettings data={sessionPresenceSettings} />}
              {/* The margin stays on a wrapper: a style on the field would move it off the design-system Input */}
              <div style={{ marginTop: 20 }}>
                <Field
                  component={TextField}
                  type="number"
                  variant="outlined"
                  min={0}
                  max={50}
                  name="platform_login_history_count"
                  label={t_i18n('Last logins shown in the user profile (0 to hide them)')}
                  fullWidth
                  disabled={!isEnterpriseEdition}
                  helperText={t_i18n('The logins are read from the activity log: available with the Enterprise Edition only.')}
                  onSubmit={(name: string, value: string) => handleSubmitField(name, value !== '' ? value : '0')}
                />
              </div>
            </Card>
          </Grid>
        </Grid>
      </Form>
    </Formik>
  );
};

const AuthenticationGlobalSettings = () => (
  <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
    <AuthenticationGlobalSettingsContent />
  </Suspense>
);

export default AuthenticationGlobalSettings;
