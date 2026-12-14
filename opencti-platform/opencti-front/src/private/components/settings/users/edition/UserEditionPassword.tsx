import React, { FunctionComponent } from 'react';
import { graphql, useFragment } from 'react-relay';
import { Field, Form, Formik, FormikHelpers } from 'formik';
import * as Yup from 'yup';
import { Stack } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import FormHelperText from '@mui/material/FormHelperText';
import Button from '@common/button/Button';
import { commitMutation, handleError, MESSAGING$ } from '../../../../../relay/environment';
import useAuth from '../../../../../utils/hooks/useAuth';
import useGranted, { SETTINGS_SETACCESSES } from '../../../../../utils/hooks/useGranted';
import { isNone, Translate, useFormatter } from '../../../../../components/i18n';
import TextField from '../../../../../components/TextField';
import PasswordPolicies from '../../../common/form/PasswordPolicies';
import type { UserEditionPassword_user$key } from './__generated__/UserEditionPassword_user.graphql';

const userMutationFieldPatch = graphql`
  mutation UserEditionPasswordFieldPatchMutation(
    $id: ID!
    $input: [EditInput]!
  ) {
    userEdit(id: $id) {
      fieldPatch(input: $input) {
        ...UserEditionPassword_user
      }
    }
  }
`;

const userEditionPasswordFragment = graphql`
  fragment UserEditionPassword_user on User {
    id
    external
    user_service_account
    account_status
    password_valid_until
  }
`;

interface PasswordFormValues {
  password: string;
  confirmation: string;
}

const userValidation = (t: Translate) => Yup.object().shape({
  password: Yup.string().required(t('This field is required')),
  confirmation: Yup.string()
    .oneOf([Yup.ref('password'), undefined], t('The values do not match'))
    .required(t('This field is required')),
});

interface UserEditionPasswordProps {
  user: UserEditionPassword_user$key;
}

const UserEditionPassword: FunctionComponent<UserEditionPasswordProps> = ({ user: userKey }) => {
  const { t_i18n, fld } = useFormatter();
  const theme = useTheme();
  const hasSetAccess = useGranted([SETTINGS_SETACCESSES]);
  const { me } = useAuth();
  const user = useFragment(userEditionPasswordFragment, userKey);
  const isLoggedUser = user.id === me.id;
  const external = user.external === true;
  const isLocked = user.account_status === 'Locked';
  const formattedExpiry = isNone(user.password_valid_until)
    ? null
    : fld(user.password_valid_until);
  const initialValues: PasswordFormValues = { password: '', confirmation: '' };

  const handleForcePasswordChange = () => {
    commitMutation({
      mutation: userMutationFieldPatch,
      variables: {
        id: user.id,
        input: { key: 'password_valid_until', value: [new Date().toISOString()] },
      },
      onCompleted: () => {
        MESSAGING$.notifySuccess(t_i18n('Password change will be required at next login'));
      },
      onError: (error: Error) => {
        handleError(error);
      },
    });
  };

  const onSubmit = (values: PasswordFormValues, { setSubmitting, resetForm }: FormikHelpers<PasswordFormValues>) => {
    const field = { key: 'password', value: values.password };
    commitMutation({
      mutation: userMutationFieldPatch,
      variables: {
        id: user.id,
        input: field,
      },
      setSubmitting,
      onCompleted: () => {
        setSubmitting(false);
        MESSAGING$.notifySuccess(t_i18n('The password has been updated'));
        resetForm();
      },
    });
  };
  if (!hasSetAccess && !isLoggedUser) { // org admin only -> cannot change passwords for other users
    return (
      <div>
        {!external && !isLocked && (
          <Button
            variant="primary"
            onClick={handleForcePasswordChange}
            style={{ marginLeft: theme.spacing(2) }}
          >
            {t_i18n('Force password change')}
          </Button>
        )}
      </div>
    );
  }

  return (
    <Formik
      enableReinitialize={true}
      initialValues={initialValues}
      validationSchema={userValidation(t_i18n)}
      onSubmit={onSubmit}
    >
      {({ submitForm, isSubmitting }) => (
        <Form style={{ marginTop: theme.spacing(2) }}>
          <Stack sx={{ gap: 2.5 }}>
            <PasswordPolicies
              audience={isLoggedUser ? 'self' : 'admin'}
              hideHistory={external || user.user_service_account === true}
            />
            <Field
              component={TextField}
              variant="outlined"
              name="password"
              label={t_i18n('Password')}
              type="password"
              fullWidth={true}
            />
            <Field
              component={TextField}
              variant="outlined"
              name="confirmation"
              label={t_i18n('Confirmation')}
              type="password"
              fullWidth={true}
            />
          </Stack>
          <div style={{ marginTop: 20, textAlign: 'right' }}>
            {!external && !isLocked && (
              <Button
                variant="secondary"
                onClick={handleForcePasswordChange}
                style={{ marginLeft: theme.spacing(2) }}
              >
                {t_i18n('Force password change')}
              </Button>
            )}
            <Button
              onClick={submitForm}
              disabled={isSubmitting}
              style={{ marginLeft: theme.spacing(2) }}
            >
              {t_i18n('Update')}
            </Button>
          </div>
          {formattedExpiry && (
            <FormHelperText style={{ marginTop: 8 }}>
              {`Expiry: ${formattedExpiry}`}
            </FormHelperText>
          )}
        </Form>
      )}
    </Formik>
  );
};

export default UserEditionPassword;
