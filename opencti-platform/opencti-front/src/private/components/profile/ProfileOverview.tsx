import Button from '@common/button/Button';
import Card from '@common/card/Card';
import { LockOutlined, NoEncryptionOutlined } from '@mui/icons-material';
import { ListItem, ListItemText, Stack, Switch } from '@mui/material';
import Alert from '@mui/material/Alert';
import Dialog from '@common/dialog/Dialog';
import { useTheme } from '@mui/material/styles';
import { Field, Form, Formik, FormikHelpers } from 'formik';
import qrcode from 'qrcode';
import { pick } from 'ramda';
import React, { FunctionComponent, useEffect, useState } from 'react';
import { graphql, useFragment } from 'react-relay';
import { Link } from 'react-router';
import * as Yup from 'yup';
import { availableLanguage } from '../../../components/AppIntlProvider';
import Label from '../../../components/common/label/Label';
import SelectFieldFds, { SelectItem } from '../../../components/fields/SelectFieldFds';
import { Translate, useFormatter } from '../../../components/i18n';
import Loader from '../../../components/Loader';
import TextField from '../../../components/TextField';
import OtpInputField, { OTP_CODE_SIZE } from '../../../public/components/login/OtpInputField';
import { commitMutation, MESSAGING$, QueryRenderer } from '../../../relay/environment';
import { convertOrganizations } from '../../../utils/edition';
import { fieldSpacingContainerStyle } from '../../../utils/field';
import useConnectedDocumentModifier from '../../../utils/hooks/useConnectedDocumentModifier';
import useGranted, { APIACCESS_USETOKEN, KNOWLEDGE } from '../../../utils/hooks/useGranted';
import useHelper from '../../../utils/hooks/useHelper';
import { PASSWORD_REUSED, passwordChangeErrorCode, passwordChangeErrorMessages, showPasswordFieldError } from '../../../utils/passwordChangeErrors';
import NotifierField from '../common/form/NotifierField';
import ObjectOrganizationField from '../common/form/ObjectOrganizationField';
import PasswordPolicies from '../common/form/PasswordPolicies';
import HomeDashboardSettings from '../HomeDashboardSettings';
import TokenCreationDrawer from './api_tokens/TokenCreationDrawer';
import TokenList from './api_tokens/TokenList';
import ProfileLocalStorage from './ProfileLocalStorage';
import ProfileSearchShortcut from './ProfileSearchShortcut';
import ProfileOverviewXtmOneMcp from './ProfileOverviewXtmOneMcp';
import ProfileLoginHistory from './ProfileLoginHistory';
import TextareaField from '../../../components/TextareaField';
import ItemCopy from '../../../components/ItemCopy';
import { dateDisplayFieldValue } from '../../../utils/dateDisplay';
import DateDisplayFields from '../settings/DateDisplayFields';
import type { ProfileOverview_me$key } from './__generated__/ProfileOverview_me.graphql';
import type { ProfileOverview_about$key } from './__generated__/ProfileOverview_about.graphql';
import type { ProfileOverview_settings$key } from './__generated__/ProfileOverview_settings.graphql';
import type { ProfileOverviewOTPQuery$data } from './__generated__/ProfileOverviewOTPQuery.graphql';
import type { ProfileQuery$data } from './__generated__/ProfileQuery.graphql';
import type { FieldOption } from '../../../utils/field';

const profileOverviewFieldPatch = graphql`
  mutation ProfileOverviewFieldPatchMutation(
    $input: [EditInput]!
    $password: String
  ) {
    meEdit(input: $input, password: $password) {
      ...ProfileOverview_me
    }
  }
`;

const generateOTP = graphql`
  query ProfileOverviewOTPQuery {
    otpGeneration {
      secret
      uri
    }
  }
`;

const validateOtpPatch = graphql`
  mutation ProfileOverviewOtpMutation($input: UserOTPActivationInput) {
    otpActivation(input: $input) {
      ...ProfileOverview_me
    }
  }
`;

const disableOtpPatch = graphql`
  mutation ProfileOverviewOtpDisableMutation {
    otpDeactivation {
      ...ProfileOverview_me
    }
  }
`;

const userValidation = (t: Translate) => Yup.object().shape({
  name: Yup.string().required(t('This field is required')),
  user_email: Yup.string()
    .required(t('This field is required'))
    .email(t('The value must be an email address')),
  personal_notifiers: Yup.array(),
  firstname: Yup.string().nullable(),
  lastname: Yup.string().nullable(),
  theme: Yup.string().nullable(),
  language: Yup.string().nullable(),
  description: Yup.string().nullable(),
  otp_activated: Yup.boolean(),
  unit_system: Yup.string().nullable(),
  date_format: Yup.string().nullable(),
  time_format: Yup.string().nullable(),
  submenu_show_icons: Yup.boolean(),
  submenu_auto_collapse: Yup.boolean(),
  monochrome_labels: Yup.boolean(),
  unsubscribed_news_feed_types: Yup.array().of(Yup.string()),
});

const passwordValidation = (t: Translate) => Yup.object().shape({
  current_password: Yup.string().required(t('This field is required')),
  password: Yup.string().required(t('This field is required')),
  confirmation: Yup.string()
    .oneOf([Yup.ref('password'), undefined], t('The values do not match'))
    .required(t('This field is required')),
});

interface PasswordFormValues {
  current_password: string;
  password: string;
  confirmation: string;
}

interface OtpProps {
  closeFunction: () => void;
  secret: string;
  uri: string;
}

const Otp: FunctionComponent<OtpProps> = ({ closeFunction, secret, uri }) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme();
  const [otpQrImage, setOtpQrImage] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [inputDisable, setInputDisable] = useState(false);
  const handleChange = (data: string) => setCode(data);
  if (code.length === OTP_CODE_SIZE && !inputDisable) {
    setInputDisable(true);
    commitMutation({
      mutation: validateOtpPatch,
      variables: { input: { secret, code } },
      onError: () => {
        setInputDisable(false);
        setCode('');
        return setError(t_i18n('The code is not correct.'));
      },
      onCompleted: () => {
        setError(null);
        return closeFunction();
      },
    });
  }
  useEffect(() => {
    qrcode.toDataURL(
      uri,
      (err: Error | null | undefined, imageUrl: string) => {
        if (err) {
          setOtpQrImage('');
          return;
        }
        setOtpQrImage(imageUrl);
      },
    );
  }, [uri, theme]);
  return (
    <div style={{ textAlign: 'center' }}>
      <img src={otpQrImage} style={{ width: 265 }} alt={t_i18n('QR code for two-factor authentication')} />
      {error ? (
        <Alert
          severity="error"
          variant="outlined"
          style={{ margin: '15px 0' }}
        >
          {error}
        </Alert>
      ) : (
        <Alert
          severity="info"
          variant="outlined"
          style={{ margin: '15px 0' }}
        >
          {t_i18n('Type the code generated in your application')}
        </Alert>
      )}
      <OtpInputField
        value={code}
        onChange={handleChange}
        isDisabled={inputDisable}
      />
    </div>
  );
};

const OtpComponent: FunctionComponent<{ closeFunction: () => void }> = ({ closeFunction }) => (
  <QueryRenderer
    query={generateOTP}
    render={({ props }: { props: ProfileOverviewOTPQuery$data | null }) => {
      if (props?.otpGeneration) {
        return (
          <Otp
            closeFunction={closeFunction}
            secret={props.otpGeneration.secret}
            uri={props.otpGeneration.uri}
          />
        );
      }
      return <Loader />;
    }}
  />
);

const profileOverviewMeFragment = graphql`
  fragment ProfileOverview_me on MeUser {
    id
    name
    user_email
    external
    firstname
    lastname
    language
    theme
    otp_activated
    description
    unit_system
    date_format
    time_format
    submenu_show_icons
    submenu_auto_collapse
    monochrome_labels
    unsubscribed_news_feed_types
    personal_notifiers {
      id
      name
    }
    objectOrganization {
      edges {
        node {
          name
        }
      }
    }
    ...TokenList_node
    ...ProfileLoginHistory_me
  }
`;

const profileOverviewAboutFragment = graphql`
  fragment ProfileOverview_about on AppInfo {
    version
  }
`;

const profileOverviewSettingsFragment = graphql`
  fragment ProfileOverview_settings on Settings {
    otp_mandatory
    platform_notifier_auto_trigger_assignee
    platform_date_format
    platform_time_format
    ...ProfileLoginHistory_settings
  }
`;

interface ProfileOverviewProps {
  me: ProfileOverview_me$key;
  about: ProfileOverview_about$key | null | undefined;
  settings: ProfileOverview_settings$key;
  themes: ProfileQuery$data['themes'];
}

const ProfileOverview: FunctionComponent<ProfileOverviewProps> = ({ me: meKey, about: aboutKey, settings: settingsKey, themes }) => {
  const { t_i18n } = useFormatter();
  const me = useFragment(profileOverviewMeFragment, meKey);
  const about = useFragment(profileOverviewAboutFragment, aboutKey);
  const settings = useFragment(profileOverviewSettingsFragment, settingsKey);
  const { external, otp_activated: useOtp } = me;
  const { isPlaygroundEnable } = useHelper();
  const { setTitle } = useConnectedDocumentModifier();
  setTitle(t_i18n('Profile'));
  const objectOrganization = convertOrganizations(me);
  const [display2FA, setDisplay2FA] = useState(false);
  const hasKnowledgeAccess = useGranted([KNOWLEDGE]);
  const hasAccessTokenCapability = useGranted([APIACCESS_USETOKEN]);
  const [displayTokenCreation, setDisplayTokenCreation] = useState(false);

  const fieldNames: (keyof typeof me)[] = [
    'name',
    'description',
    'user_email',
    'firstname',
    'lastname',
    'theme',
    'language',
    'otp_activated',
    'unit_system',
    'date_format',
    'time_format',
    'submenu_show_icons',
    'submenu_auto_collapse',
    'monochrome_labels',
  ];

  const initialValues = {
    ...pick(fieldNames, me),
    objectOrganization,
    personal_notifiers: (me.personal_notifiers ?? []).map(({ id, name }) => ({ value: id, label: name })),
    // A stored "Date only" is no longer offered: the selects show it as "Platform default".
    date_format: dateDisplayFieldValue(me.date_format),
    time_format: dateDisplayFieldValue(me.time_format),
  };

  const disableOtp = () => {
    commitMutation({
      mutation: disableOtpPatch,
      variables: {},
    });
  };

  const handleSubmitField = (name: string, value: unknown) => {
    userValidation(t_i18n)
      .validateAt(name, { [name]: value })
      .then(() => {
        commitMutation({
          mutation: profileOverviewFieldPatch,
          variables: { input: { key: name, value } },
        });
      })
      .catch(() => false);
  };

  const handleSubmitPasswords = (
    values: PasswordFormValues,
    { setSubmitting, resetForm, setFieldValue, setFieldTouched, setFieldError }: FormikHelpers<PasswordFormValues>,
  ) => {
    const field = { key: 'password', value: values.password };
    commitMutation({
      mutation: profileOverviewFieldPatch,
      variables: {
        input: field,
        password: values.current_password,
      },
      setSubmitting,
      onCompleted: () => {
        setSubmitting(false);
        MESSAGING$.notifySuccess('The password has been updated');
        resetForm();
      },
      onError: (error: Error) => {
        if (passwordChangeErrorCode(error) === PASSWORD_REUSED) {
          // The current password stays filled: only the new one has to change
          showPasswordFieldError(
            { setFieldValue, setFieldTouched, setFieldError },
            passwordChangeErrorMessages(t_i18n)[PASSWORD_REUSED],
            'password',
            ['password', 'confirmation'],
          );
        }
      },
    });
  };

  const themeList = themes?.edges
    ?.flatMap((edge) => (edge?.node ? [edge.node] : []))
    ?? [];

  return (
    <Stack
      sx={{
        gap: 2,
        width: 900,
        margin: '0 auto',
      }}
    >
      <TokenCreationDrawer
        userId={me.id}
        open={displayTokenCreation}
        onClose={() => setDisplayTokenCreation(false)}
      />
      <Dialog
        open={display2FA}
        onClose={() => setDisplay2FA(false)}
        title={t_i18n('Enable two-factor authentication')}
        size="small"
      >
        <OtpComponent closeFunction={() => setDisplay2FA(false)} />
      </Dialog>
      <Card title={`${t_i18n('Profile')} ${external && `(${t_i18n('external')})`}`}>
        <Formik
          enableReinitialize={true}
          initialValues={initialValues}
          validationSchema={userValidation(t_i18n)}
          onSubmit={() => {}}
        >
          {() => (
            <Form>
              <Field
                component={TextField}
                variant="outlined"
                name="name"
                disabled={external}
                label={t_i18n('Name')}
                fullWidth={true}
                onSubmit={handleSubmitField}
              />
              <Field
                component={TextField}
                variant="outlined"
                name="user_email"
                disabled={external}
                label={t_i18n('Email address')}
                fullWidth={true}
                className="mt-4"
                onSubmit={handleSubmitField}
              />
              <ObjectOrganizationField
                name="objectOrganization"
                label="Organizations"
                disabled={true}
                style={fieldSpacingContainerStyle}
                outlined={false}
              />
              <Field
                component={TextField}
                variant="outlined"
                name="firstname"
                label={t_i18n('Firstname')}
                fullWidth={true}
                className="mt-4"
                onSubmit={handleSubmitField}
              />
              <Field
                component={TextField}
                variant="outlined"
                name="lastname"
                label={t_i18n('Lastname')}
                fullWidth={true}
                className="mt-4"
                onSubmit={handleSubmitField}
              />
              <Field
                component={TextareaField}
                variant="outlined"
                name="description"
                label={t_i18n('Description')}
                fullWidth={true}
                multiline={true}
                rows={4}
                className="mt-4"
                onSubmit={handleSubmitField}
                resize="vertical"
              />
            </Form>
          )}
        </Formik>
      </Card>
      <Card title={t_i18n('User experience')}>
        <Formik
          enableReinitialize={true}
          initialValues={initialValues}
          validationSchema={userValidation(t_i18n)}
          onSubmit={() => {}}
        >
          {() => (
            <Form>
              <Field
                component={SelectFieldFds}
                variant="outlined"
                name="theme"
                label={t_i18n('Theme')}
                fullWidth={true}
                inputProps={{
                  name: 'theme',
                  id: 'theme',
                }}
                containerstyle={{ width: '100%' }}
                onChange={handleSubmitField}
              >
                <SelectItem value="default">{t_i18n('Default')}</SelectItem>
                {themeList.map(({ id, name }) => (
                  <SelectItem key={id} value={id}>{name}</SelectItem>
                ))}
              </Field>
              <Field
                component={SelectFieldFds}
                variant="outlined"
                name="language"
                label={t_i18n('Language')}
                fullWidth={true}
                inputProps={{
                  name: 'language',
                  id: 'language',
                }}
                containerstyle={fieldSpacingContainerStyle}
                onChange={handleSubmitField}
              >
                <SelectItem value="auto"><em>{t_i18n('Automatic')}</em></SelectItem>
                {
                  availableLanguage.map(({ value, label }) => <SelectItem key={value} value={value}>{label}</SelectItem>)
                }
              </Field>
              <Field
                component={SelectFieldFds}
                variant="outlined"
                name="unit_system"
                label={t_i18n('Unit system')}
                fullWidth={true}
                inputProps={{ name: 'unit_system', id: 'unit_system' }}
                containerstyle={fieldSpacingContainerStyle}
                onChange={handleSubmitField}
              >
                <SelectItem value="auto"><em>{t_i18n('Automatic')}</em></SelectItem>
                <SelectItem value="Imperial">{t_i18n('Imperial')}</SelectItem>
                <SelectItem value="Metric">{t_i18n('Metric')}</SelectItem>
              </Field>
              <DateDisplayFields
                scope="user"
                dateName="date_format"
                timeName="time_format"
                platform={settings}
                onSubmitField={handleSubmitField}
              />
              <ListItem style={{ padding: '20px 0 0 0' }}>
                <ListItemText
                  primary={t_i18n('Show left navigation submenu icons')}
                />
                <Field
                  component={Switch}
                  variant="outlined"
                  name="submenu_show_icons"
                  checked={initialValues.submenu_show_icons}
                  onChange={(_: React.ChangeEvent, value: boolean) => handleSubmitField('submenu_show_icons', value)}
                />
              </ListItem>
              <ListItem style={{ padding: '10px 0 0 0' }}>
                <ListItemText
                  primary={t_i18n('Auto collapse submenus in left navigation')}
                />
                <Field
                  component={Switch}
                  variant="outlined"
                  name="submenu_auto_collapse"
                  checked={initialValues.submenu_auto_collapse}
                  onChange={(_: React.ChangeEvent, value: boolean) => handleSubmitField('submenu_auto_collapse', value)}
                />
              </ListItem>
              {/* <ListItem style={{ padding: '10px 0 0 0' }}>
                <ListItemText
                  primary={t_i18n('Monochrome labels and entity types')}
                />
                <Field
                  component={Switch}
                  variant="outlined"
                  name="monochrome_labels"
                  checked={initialValues.monochrome_labels}
                  onChange={(_, value) => handleSubmitField('monochrome_labels', value)}
                />
              </ListItem> */}
              <Alert
                severity="info"
                variant="outlined"
                style={{ margin: '10px 0 0 0' }}
              >
                {settings.platform_notifier_auto_trigger_assignee
                  ? t_i18n('When an event happens on a knowledge your participate, you will receive notification through your personal notifiers')
                  : t_i18n('Automatic notifications for assignees and participants have been disabled by your platform administrator')
                }
              </Alert>
              {settings.platform_notifier_auto_trigger_assignee && (
                <NotifierField
                  label={t_i18n('Personal notifiers')}
                  name="personal_notifiers"
                  onChange={(name: string, values: FieldOption[]) => handleSubmitField(name, values.map(({ value }) => value))}
                />
              )}
            </Form>
          )}
        </Formik>
        <ProfileSearchShortcut />
      </Card>
      {hasKnowledgeAccess ? (
        <Card title={t_i18n('Dashboard settings')}>
          <HomeDashboardSettings />
        </Card>
      ) : null}
      <Card title={t_i18n('Authentication')}>
        <div style={{ float: 'right', marginTop: -5 }}>
          {useOtp && (
            <Button
              type="button"
              startIcon={<NoEncryptionOutlined />}
              onClick={disableOtp}
              keepMui
              disabled={settings.otp_mandatory === true}
            >
              {t_i18n('Disable two-factor authentication')}
            </Button>
          )}
          {!useOtp && (
            <Button
              type="button"
              color="secondary"
              startIcon={<LockOutlined />}
              onClick={() => setDisplay2FA(true)}
              keepMui
            >
              {t_i18n('Enable two-factor authentication')}
            </Button>
          )}
        </div>
        <div className="clearfix" />
        {!external && (
          <Formik
            enableReinitialize={true}
            initialValues={{
              current_password: '',
              password: '',
              confirmation: '',
            }}
            validationSchema={passwordValidation(t_i18n)}
            onSubmit={handleSubmitPasswords}
          >
            {({ submitForm, isSubmitting, values }) => (
              <Form style={{ margin: '20px 0 20px 0' }}>
                <Stack sx={{
                  gap: 2,
                }}
                >
                  <Field
                    component={TextField}
                    variant="outlined"
                    name="current_password"
                    label={t_i18n('Current password')}
                    type="password"
                    fullWidth={true}
                    disabled={external}
                  />
                  <PasswordPolicies value={values.password} />
                  <Field
                    component={TextField}
                    variant="outlined"
                    name="password"
                    label={t_i18n('New password')}
                    type="password"
                    fullWidth={true}
                    disabled={external}
                  />
                  <Field
                    component={TextField}
                    variant="outlined"
                    name="confirmation"
                    label={t_i18n('Confirmation')}
                    type="password"
                    fullWidth={true}
                    disabled={external}
                  />
                </Stack>
                <div style={{ display: 'flex', justifyContent: 'end', marginTop: 16 }}>
                  <Button
                    type="button"
                    onClick={submitForm}
                    disabled={external || isSubmitting}
                    keepMui
                  >
                    {t_i18n('Update')}
                  </Button>
                </div>
              </Form>
            )}
          </Formik>
        )}
      </Card>
      <ProfileLoginHistory me={me} settings={settings} />
      <Card title={t_i18n('API access')}>
        <div>
          <Label>{t_i18n('OpenCTI version')}</Label>
          <pre>{about?.version}</pre>
          <Stack sx={{
            gap: 2,
          }}
          >
            <Stack
              direction="row"
              sx={{
                justifyContent: 'flex-end',
                gap: 1,
              }}
            >
              {hasAccessTokenCapability && isPlaygroundEnable() && (
                <Button
                  variant="secondary"
                  component={Link}
                  to="/public/graphql"
                  target="_blank"
                >
                  {t_i18n('Playground')}
                </Button>
              )}
              {hasAccessTokenCapability && (
                <Button
                  onClick={() => setDisplayTokenCreation(true)}
                >
                  {t_i18n('Generate Token')}
                </Button>
              )}
            </Stack>
            <TokenList node={me} />
          </Stack>
        </div>
      </Card>
      <ProfileOverviewXtmOneMcp />
      <ProfileLocalStorage />
      {about.build_commit && (
        <Card title={t('Build commit')}>
          <ItemCopy content={about.build_commit.slice(0, 7)} value={about.build_commit} variant="inLine" />
        </Card>
      )}
    </Stack>
  );
};

ProfileOverviewComponent.propTypes = {
  t: PropTypes.func,
  me: PropTypes.object,
  about: PropTypes.object,
  settings: PropTypes.object,
  themes: PropTypes.object,
};

const ProfileOverview = createFragmentContainer(ProfileOverviewComponent, {
  me: graphql`
    fragment ProfileOverview_me on MeUser {
      id
      name
      user_email
      external
      firstname
      lastname
      language
      theme
      otp_activated
      description
      unit_system
      date_format
      time_format
      submenu_show_icons
      submenu_auto_collapse
      monochrome_labels
      unsubscribed_news_feed_types
      personal_notifiers {
        id
        name
      }
      objectOrganization {
        edges {
          node {
            name
          }
        }
      }
      ...TokenList_node
      ...ProfileLoginHistory_me
    }
  `,
  about: graphql`
    fragment ProfileOverview_about on AppInfo {
      version
      build_commit
    }
  `,
  settings: graphql`
    fragment ProfileOverview_settings on Settings {
      otp_mandatory
      platform_notifier_auto_trigger_assignee
      ...ProfileLoginHistory_settings
    }
  `,
});

export default inject18n(ProfileOverview);
