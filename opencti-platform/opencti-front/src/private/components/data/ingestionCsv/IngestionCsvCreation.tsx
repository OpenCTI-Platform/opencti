import Button from '@common/button/Button';
import FormButtonContainer from '@common/form/FormButtonContainer';
import { CsvMapperFieldSearchQuery } from '@components/common/form/__generated__/CsvMapperFieldSearchQuery.graphql';
import CsvMapperField, { csvMapperQuery } from '@components/common/form/CsvMapperField';
import { ExternalReferencesValues } from '@components/common/form/ExternalReferencesField';
import ObjectMarkingField from '@components/common/form/ObjectMarkingField';
import IngestionCreationUserHandling, { BasicUserHandlingValues } from '@components/data/IngestionCreationUserHandling';
import { IngestionAuthType, IngestionCsvCreationMutation$data } from '@components/data/ingestionCsv/__generated__/IngestionCsvCreationMutation.graphql';
import { IngestionCsvCreationUsersQuery$data } from '@components/data/ingestionCsv/__generated__/IngestionCsvCreationUsersQuery.graphql';
import { IngestionCsvEditionContainerQuery } from '@components/data/ingestionCsv/__generated__/IngestionCsvEditionContainerQuery.graphql';
import {
  IngestionCsvEditionFragment_ingestionCsv$data,
  IngestionCsvEditionFragment_ingestionCsv$key,
} from '@components/data/ingestionCsv/__generated__/IngestionCsvEditionFragment_ingestionCsv.graphql';
import { IngestionCsvLinesPaginationQuery$variables } from '@components/data/ingestionCsv/__generated__/IngestionCsvLinesPaginationQuery.graphql';
import { ingestionCsvEditionFragment } from '@components/data/ingestionCsv/IngestionCsvEdition';
import { ingestionCsvEditionContainerQuery } from '@components/data/ingestionCsv/IngestionCsvEditionContainer';
import IngestionCsvFeedTestDialog from '@components/data/ingestionCsv/IngestionCsvFeedTestDialog';
import IngestionCsvInlineMapperForm from '@components/data/ingestionCsv/IngestionCsvInlineMapperForm';
import IngestionSchedulingField from '@components/data/IngestionSchedulingField';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import { Field, Form, Formik, FormikErrors } from 'formik';
import { FormikConfig } from 'formik/dist/types';
import React, { FunctionComponent, useState } from 'react';
import { graphql, PreloadedQuery, useFragment, usePreloadedQuery } from 'react-relay';
import * as Yup from 'yup';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import SelectFieldFds, { SelectItem } from '../../../../components/fields/SelectFieldFds';
import SwitchField from '../../../../components/fields/SwitchField';
import { useFormatter } from '../../../../components/i18n';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import PasswordTextField from '../../../../components/PasswordTextField';
import TextField from '../../../../components/TextField';
import { fetchQuery } from '../../../../relay/environment';
import { USER_CHOICE_MARKING_CONFIG } from '../../../../utils/csvMapperUtils';
import { convertMapper, convertUser } from '../../../../utils/edition';
import { FieldOption, fieldSpacingContainerStyle } from '../../../../utils/field';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useAuth from '../../../../utils/hooks/useAuth';
import useGranted, { SETTINGS_SETACCESSES, VIRTUAL_ORGANIZATION_ADMIN } from '../../../../utils/hooks/useGranted';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { BASIC_AUTH, CERT_AUTH, extractCA, extractCert, extractKey, extractPassword, extractUsername } from '../../../../utils/ingestionAuthentificationUtils';
import { insertNode } from '../../../../utils/store';
import Drawer, { DrawerControlledDialProps } from '../../common/drawer/Drawer';
import { CsvMapperAddInput } from '../csvMapper/CsvMapperUtils';
import IngestionCsvInlineWrapper from './IngestionCsvInlineWrapper';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@filigran/design-system';

const initCSVCreateForm: IngestionCsvAddInput = {
  name: '',
  description: '',
  uri: '',
  csv_mapper_type: false,
  csv_mapper: undefined,
  csv_mapper_id: '',
  scheduling_period: 'PT1H',
  authentication_type: 'none',
  authentication_value: '',
  user_id: '',
  automatic_user: true,
  confidence_level: '50',
  username: '',
  password: '',
  cert: '',
  key: '',
  ca: '',
  markings: [],
  ssl_verify: true,
};

const ingestionCsvCreationMutation = graphql`
  mutation IngestionCsvCreationMutation($input: IngestionCsvAddInput!) {
    ingestionCsvAdd(input: $input) {
      id
      ...IngestionCsvLine_node
    }
  }
`;

export const ingestionCsvCreationUsersQuery = graphql`
    query IngestionCsvCreationUsersQuery(
        $name: String!
    ) {
        userAlreadyExists(
            name: $name
        )
    }
`;

interface IngestionCsvCreationProps {
  paginationOptions?: IngestionCsvLinesPaginationQuery$variables | null | undefined;
  handleClose?: () => void;
  // Called with the id of the created feed, once the creation drawer has closed.
  onCreated?: (id: string) => void;
  ingestionCsvData?: IngestionCsvEditionFragment_ingestionCsv$data | null;
  triggerButton?: boolean;
  drawerSettings?: {
    title: string;
    button: string;
  };
}

interface IngestionCsvCreationContainerProps extends IngestionCsvCreationProps {
  queryRef?: PreloadedQuery<IngestionCsvEditionContainerQuery>;
  open?: boolean;

}

export interface IngestionCsvAddInput extends BasicUserHandlingValues {
  name: string;
  message?: string | null;
  references?: ExternalReferencesValues;
  description?: string | null;
  scheduling_period?: string | null;
  uri: string;
  csv_mapper_type?: boolean;
  csv_mapper?: CsvMapperAddInput;
  csv_mapper_id?: string | FieldOption;
  authentication_type: IngestionAuthType | string;
  authentication_value?: string | null;
  ingestion_running?: boolean | null;
  user_id: string | FieldOption;
  automatic_user?: boolean;
  confidence_level?: string;
  username?: string;
  password?: string;
  cert?: string;
  key?: string;
  ca?: string;
  markings: FieldOption[];
  ssl_verify?: boolean;
}

const resolveHasUserChoiceCsvMapper = (option: FieldOption & {
  representations: { attributes: { key: string; default_values: { name: string }[] | string[] }[] }[];
}) => {
  return option.representations.some(
    (representation) => representation.attributes.some(
      (attribute) => attribute.key === 'objectMarking' && attribute.default_values.some(
        (value) => (typeof value === 'string' ? value === USER_CHOICE_MARKING_CONFIG : value?.name === USER_CHOICE_MARKING_CONFIG),
      ),
    ),
  );
};

const CreateIngestionCsvControlledDial = (props: DrawerControlledDialProps) => (
  <CreateEntityControlledDial
    entityType="IngestionCsv"
    {...props}
  />
);

const IngestionCsvCreation: FunctionComponent<IngestionCsvCreationProps> = ({ paginationOptions, handleClose, onCreated, ingestionCsvData, drawerSettings }) => {
  const { t_i18n } = useFormatter();
  const isGranted = useGranted([SETTINGS_SETACCESSES, VIRTUAL_ORGANIZATION_ADMIN]);
  const { me } = useAuth();

  const [open, setOpen] = useState(false);
  const [isCreateDisabled, setIsCreateDisabled] = useState(true);
  const [hasUserChoiceCsvMapper, setHasUserChoiceCsvMapper] = useState(false);
  const [creatorId] = useState('');
  const [currentTab, setCurrentTab] = useState('overview');
  const handleChangeTab = (value: string) => {
    setCurrentTab(value);
  };

  const updateObjectMarkingField = async (
    setFieldValue: (field: string, value: FieldOption[], shouldValidate?: boolean) => Promise<void | FormikErrors<IngestionCsvAddInput>>,
    values: IngestionCsvAddInput,
  ) => {
    await setFieldValue('markings', values.markings);
  };
  const onCsvMapperSelection = async (
    option: FieldOption & {
      representations: { attributes: { key: string; default_values: { name: string }[] | string[] }[] }[];
    },
    {
      setFieldValue,
      values,
    }: {
      setFieldValue: ((field: string, value: FieldOption[], shouldValidate?: boolean) => Promise<void | FormikErrors<IngestionCsvAddInput>>);
      values: IngestionCsvAddInput;
    },
  ) => {
    const hasUserChoiceCsvMapperRepresentations = resolveHasUserChoiceCsvMapper(option);
    setHasUserChoiceCsvMapper(hasUserChoiceCsvMapperRepresentations);
    await updateObjectMarkingField(setFieldValue, values);
  };
  const ingestionCsvCreationValidation = () => Yup.object().shape({
    name: Yup.string().trim().min(2).required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
    uri: Yup.string().required(t_i18n('This field is required')),
    authentication_type: Yup.string().required(t_i18n('This field is required')),
    authentication_value: Yup.string().nullable(),
    csv_mapper_type: Yup.string(),
    csv_mapper: Yup.object(),
    csv_mapper_id: Yup.object(),
    username: Yup.string().nullable(),
    password: Yup.string().nullable(),
    cert: Yup.string().nullable(),
    key: Yup.string().nullable(),
    ca: Yup.string().nullable(),
    user_id: Yup.object(),
    automatic_user: Yup.boolean(),
    confidence_level: Yup.number().nullable(),
  });

  const [commit] = useApiMutation(ingestionCsvCreationMutation);
  const onSubmit: FormikConfig<IngestionCsvAddInput>['onSubmit'] = async (
    values,
    { setSubmitting, resetForm, setFieldError },
  ) => {
    // Check if user does not already exist.
    if (values.automatic_user !== false) {
      const existingUsers = await fetchQuery(ingestionCsvCreationUsersQuery, {
        name: (values.user_id as FieldOption).value,
      })
        .toPromise();

      if ((existingUsers as IngestionCsvCreationUsersQuery$data)?.userAlreadyExists) {
        setSubmitting(false);
        setFieldError('user_id', t_i18n('This service account already exists. Change the feed\'s name to change the automatically created service account name'));
        return;
      }
    }
    if (typeof values.user_id === 'string' ? values.user_id.length < 2 : values.user_id?.value.length < 2) {
      setSubmitting(false);
      setFieldError('user_id', t_i18n('Please choose a user responsible for data creation'));
      return;
    }
    let authenticationValue = ingestionCsvData?.authentication_value ?? values.authentication_value;
    if (values.authentication_type === 'basic') {
      authenticationValue = `${values.username}:${values.password}`;
    } else if (values.authentication_type === 'certificate') {
      authenticationValue = `${values.cert}:${values.key}:${values.ca}`;
    }
    const markings = values.markings?.map((option) => option.value);
    const input = {
      name: values.name,
      description: values.description,
      scheduling_period: values.scheduling_period,
      uri: values.uri,
      csv_mapper_type: values.csv_mapper_type ? 'id' : 'inline',
      csv_mapper: JSON.stringify(values.csv_mapper) ?? undefined,
      csv_mapper_id: typeof values.csv_mapper_id === 'string' ? values.csv_mapper_id : values.csv_mapper_id?.value,
      authentication_type: values.authentication_type,
      authentication_value: authenticationValue,
      user_id: typeof values.user_id === 'string' ? values.user_id : values.user_id?.value,
      automatic_user: values.automatic_user ?? true,
      ...((values.automatic_user !== false) && { confidence_level: Number(values.confidence_level) }),
      markings: markings ?? [],
      ssl_verify: values.ssl_verify,
    };
    commit({
      variables: {
        input,
      },
      updater: (store) => {
        insertNode(
          store,
          'Pagination_ingestionCsvs',
          paginationOptions,
          'ingestionCsvAdd',
        );
      },
      onCompleted: (response) => {
        setSubmitting(false);
        setIsCreateDisabled(true);
        resetForm();
        const createdId = (response as IngestionCsvCreationMutation$data).ingestionCsvAdd?.id;
        if (createdId) onCreated?.(createdId);
      },
      onError: () => {
        setSubmitting(false);
      },
    });
  };
  const queryRef = useQueryLoading<CsvMapperFieldSearchQuery>(csvMapperQuery);
  const initialValues: IngestionCsvAddInput = ingestionCsvData ? {
    ...ingestionCsvData,
    name: `${ingestionCsvData.name}`,
    scheduling_period: ingestionCsvData.scheduling_period ?? 'PT1H',
    // In case the csv_mapper_id is not know, that mean we are in the older model where we link to an id by default
    csv_mapper_type: ingestionCsvData.csv_mapper_type === null ? true : ingestionCsvData.csv_mapper_type === 'id',
    csv_mapper: undefined,
    csv_mapper_id: ingestionCsvData.csv_mapper_type === 'inline' ? undefined : convertMapper(ingestionCsvData, 'csvMapper'),
    user_id: convertUser(ingestionCsvData, 'user'),
    username: ingestionCsvData.authentication_type === BASIC_AUTH ? extractUsername(ingestionCsvData.authentication_value) : undefined,
    password: ingestionCsvData.authentication_type === BASIC_AUTH ? extractPassword(ingestionCsvData.authentication_value) : undefined,
    cert: ingestionCsvData.authentication_type === CERT_AUTH ? extractCert(ingestionCsvData.authentication_value) : undefined,
    key: ingestionCsvData.authentication_type === CERT_AUTH ? extractKey(ingestionCsvData.authentication_value) : undefined,
    ca: ingestionCsvData.authentication_type === CERT_AUTH ? extractCA(ingestionCsvData.authentication_value) : undefined,
    markings: me.allowed_marking?.filter(
      (marking) => ingestionCsvData.markings?.includes(marking.id),
    ).map((marking) => ({
      label: marking.definition ?? '',
      value: marking.id,
    })) ?? [],
    ssl_verify: ingestionCsvData.ssl_verify ?? true,
  } : initCSVCreateForm;

  const disableVerify = (values: IngestionCsvAddInput): boolean => {
    const { name, uri, csv_mapper_type, csv_mapper_id, csv_mapper } = values;

    if (!uri || !name) {
      return true; // Disable if URI or name is missing
    }

    const canVerifyWithId = !!csv_mapper_type && !!csv_mapper_id;

    const canVerifyWithRawMapper = !csv_mapper_type && !!csv_mapper;

    return !(canVerifyWithId || canVerifyWithRawMapper);
  };

  return (
    <Formik<IngestionCsvAddInput>
      initialValues={initialValues}
      validationSchema={ingestionCsvCreationValidation}
      onSubmit={onSubmit}
      onReset={handleClose}
    >
      {({ submitForm, handleReset, isSubmitting, values, setFieldValue }) => (
        <>
          <Tabs value={currentTab} onValueChange={handleChangeTab}>
            <TabsList className="mb-6">
              <TabsTrigger value="overview">{t_i18n('Overview')}</TabsTrigger>
              <TabsTrigger value="mapper" disabled={values.csv_mapper_type}>{t_i18n('Inline csv mapper')}</TabsTrigger>
            </TabsList>
            {/* forceMount keeps form state across tab switches; hidden is explicit because forceMount pins Radix's own hidden to false. */}
            <TabsContent value="mapper" forceMount hidden={currentTab !== 'mapper'}>
              <IngestionCsvInlineWrapper>
                <IngestionCsvInlineMapperForm
                  csvMapper={ingestionCsvData?.csv_mapper_type === 'inline' ? (ingestionCsvData.csvMapper as CsvMapperAddInput) : undefined}
                  setCSVMapperFieldValue={setFieldValue}
                  returnCSVFormat={ingestionCsvData?.csvMapper ? setFieldValue : undefined}
                />
              </IngestionCsvInlineWrapper>
            </TabsContent>
            <Form>
              <TabsContent value="overview" forceMount hidden={currentTab !== 'overview'}>
                <Field
                  component={TextField}
                  variant="outlined"
                  name="name"
                  label={t_i18n('Name')}
                  fullWidth={true}
                />
                <Field
                  component={TextField}
                  variant="outlined"
                  name="description"
                  label={t_i18n('Description')}
                  fullWidth={true}
                  className="mt-5"
                />
                <IngestionSchedulingField />
                <Field
                  component={TextField}
                  variant="outlined"
                  name="uri"
                  label={t_i18n('CSV URL')}
                  fullWidth={true}
                  className="mt-5"
                />
                <IngestionCreationUserHandling
                  default_confidence_level={50}
                  labelTag="F"
                />
                <Box sx={{
                  marginTop: 2,
                }}
                >
                  <Field
                    component={SwitchField}
                    type="checkbox"
                    name="csv_mapper_type"
                    label={t_i18n('Existing csv mappers')}
                  />
                </Box>
                {
                  values.csv_mapper_type && queryRef && (
                    <React.Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
                      <Box sx={{ width: '100%', marginTop: 5 }}>
                        <Alert
                          severity="info"
                          variant="outlined"
                          style={{ padding: '0px 10px 0px 10px' }}
                        >
                          {t_i18n('Depending on the selected CSV mapper configurations, marking definition levels can be set in the dedicated field.')}<br />
                          <br />
                          {t_i18n('If the CSV mapper is configured with "Use default markings definitions of the user", the default markings of the user responsible for data creation are applied to the ingested entities. Otherwise, you can choose markings to apply.')}<br />
                        </Alert>
                      </Box>
                      <CsvMapperField
                        name="csv_mapper_id"
                        onChange={(_, option) => onCsvMapperSelection(option, { setFieldValue, values })}
                        isOptionEqualToValue={(option: FieldOption, { value }: FieldOption) => option.value === value}
                        queryRef={queryRef}
                      />
                    </React.Suspense>
                  )
                }
                {
                  hasUserChoiceCsvMapper && (
                    <ObjectMarkingField
                      name="markings"
                      label={t_i18n('Marking definition levels')}
                      style={fieldSpacingContainerStyle}
                      allowedMarkingOwnerId={isGranted ? creatorId : undefined}
                      setFieldValue={setFieldValue}
                    />
                  )
                }
                <Field
                  component={SelectFieldFds}
                  variant="outlined"
                  name="authentication_type"
                  label={t_i18n('Authentication type')}
                  fullWidth={true}
                  containerstyle={{
                    width: '100%',
                    marginTop: 20,
                  }}
                >
                  <SelectItem value="none">{t_i18n('None')}</SelectItem>
                  <SelectItem value="basic">
                    {t_i18n('Basic user / password')}
                  </SelectItem>
                  <SelectItem value="bearer">{t_i18n('Bearer token')}</SelectItem>
                  <SelectItem value="certificate">
                    {t_i18n('Client certificate')}
                  </SelectItem>
                </Field>
                {values.authentication_type === 'basic' && (
                  <>
                    <Field
                      component={TextField}
                      variant="outlined"
                      name="username"
                      label={t_i18n('Username')}
                      fullWidth={true}
                      className="mt-5"
                    />
                    <PasswordTextField
                      name="password"
                      label={t_i18n('Password')}
                    />
                  </>
                )}
                {values.authentication_type === 'bearer' && (
                  <PasswordTextField
                    name="authentication_value"
                    label={t_i18n('Token')}
                  />
                )}
                {values.authentication_type === 'certificate' && (
                  <>
                    <Field
                      component={TextField}
                      variant="outlined"
                      name="cert"
                      label={t_i18n('Certificate (base64)')}
                      fullWidth={true}
                      className="mt-5"
                    />
                    <PasswordTextField
                      name="key"
                      label={t_i18n('Key (base64)')}
                    />
                    <Field
                      component={TextField}
                      variant="outlined"
                      name="ca"
                      label={t_i18n('CA certificate (base64)')}
                      fullWidth={true}
                      className="mt-5"
                    />
                  </>
                )}
                <Field
                  component={SwitchField}
                  type="checkbox"
                  name="ssl_verify"
                  label={t_i18n('Verify SSL certificate')}
                  containerstyle={fieldSpacingContainerStyle}
                />
                <Box sx={{ width: '100%', marginTop: 5 }}>
                  <Alert
                    severity="info"
                    variant="outlined"
                    style={{ padding: '0px 10px 0px 10px' }}
                  >
                    {t_i18n('Please, verify the validity of the selected CSV mapper for the given URL.')}<br />
                    {t_i18n('Only successful tests allow the ingestion creation.')}
                  </Alert>
                </Box>
              </TabsContent>
              <FormButtonContainer>
                <Button
                  variant="secondary"
                  onClick={handleReset}
                  disabled={isSubmitting}
                >
                  {t_i18n('Cancel')}
                </Button>
                <Button
                  variant="secondary"
                  onClick={() => setOpen(true)}
                  disabled={disableVerify(values)}
                >
                  {t_i18n('Verify')}
                </Button>

                <Button
                  onClick={submitForm}
                  disabled={isSubmitting || isCreateDisabled}
                >
                  {drawerSettings?.button ?? t_i18n('Create')}
                </Button>

              </FormButtonContainer>

            </Form>
          </Tabs>
          <IngestionCsvFeedTestDialog
            open={open}
            onClose={() => setOpen(false)}
            values={{
              ...values,
              csv_mapper_type: values.csv_mapper_type ? 'id' : 'inline',
            }}
            setIsCreateDisabled={setIsCreateDisabled}
          />
        </>

      )}
    </Formik>
  );
};
export const IngestionCsvCreationContainer: FunctionComponent<IngestionCsvCreationContainerProps> = ({
  queryRef,
  handleClose,
  onCreated,
  open = false,
  paginationOptions,
  drawerSettings,
  ingestionCsvData,
  triggerButton = true,
}) => {
  const { t_i18n } = useFormatter();

  const ingestionCsv = queryRef
    ? usePreloadedQuery(ingestionCsvEditionContainerQuery, queryRef).ingestionCsv
    : null;
  const ingestionCsvDataRef = ingestionCsv ? useFragment<IngestionCsvEditionFragment_ingestionCsv$key>(ingestionCsvEditionFragment, ingestionCsv) : null;
  const duplicateCsvData = ingestionCsvDataRef ? {
    ...ingestionCsvDataRef,
    name: `${ingestionCsvDataRef.name} - copy`,
    csvMapper: ingestionCsvDataRef.duplicateCsvMapper,
  } as IngestionCsvEditionFragment_ingestionCsv$data : null;
  return (
    <Drawer
      key={ingestionCsvData?.id || duplicateCsvData?.id}
      title={drawerSettings?.title ?? t_i18n('Create a CSV Feed')}
      open={open}
      onClose={handleClose}
      controlledDial={triggerButton ? CreateIngestionCsvControlledDial : undefined}
    >
      {({ onClose }) => (
        <IngestionCsvCreation
          ingestionCsvData={ingestionCsvData || duplicateCsvData || undefined}
          handleClose={onClose}
          onCreated={onCreated}
          paginationOptions={paginationOptions}
          drawerSettings={drawerSettings}
        />
      )}
    </Drawer>
  );
};
