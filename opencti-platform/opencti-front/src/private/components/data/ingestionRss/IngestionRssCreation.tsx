import React, { FunctionComponent } from 'react';
import { Field, Form, Formik, FormikHelpers } from 'formik';
import Button from '@common/button/Button';
import * as Yup from 'yup';
import { graphql } from 'react-relay';

import IngestionSchedulingField from '../IngestionSchedulingField';
import Drawer, { DrawerControlledDialProps } from '../../common/drawer/Drawer';
import { useFormatter } from '../../../../components/i18n';
import TextField from '../../../../components/TextField';
import { FieldOption, fieldSpacingContainerStyle } from '../../../../utils/field';
import OpenVocabField from '../../common/form/OpenVocabField';
import CreatedByField from '../../common/form/CreatedByField';
import ObjectMarkingField from '../../common/form/ObjectMarkingField';
import { insertNode } from '../../../../utils/store';
import DateTimePickerField from '../../../../components/DateTimePickerField';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import FormButtonContainer from '@common/form/FormButtonContainer';
import IngestionCreationUserHandling from '@components/data/IngestionCreationUserHandling';
import { IngestionRssImportQuery$data } from '@components/data/__generated__/IngestionRssImportQuery.graphql';
import type { IngestionRssCreationMutation$data } from '@components/data/ingestionRss/__generated__/IngestionRssCreationMutation.graphql';
import { IngestionRssLinesDataTableQuery$variables } from '@components/data/ingestionRss/__generated__/IngestionRssLinesDataTableQuery.graphql';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import SwitchField from '../../../../components/fields/SwitchField';

const ingestionRssCreationValidation = () => {
  const { t_i18n } = useFormatter();

  return Yup.object().shape({
    name: Yup.string().required(t_i18n('This field is required')),
    description: Yup.string().nullable(),
    uri: Yup.string().required(t_i18n('This field is required')),
    object_marking_refs: Yup.array().nullable(),
    report_types: Yup.array().nullable(),
    created_by_ref: Yup.object().nullable(),
    user_id: Yup.object().nullable(),
    current_state_date: Yup.date()
      .typeError(t_i18n('The value must be a datetime (yyyy-MM-dd hh:mm (a|p)m)'))
      .nullable(),
  });
};

const CreateIngestionRssControlledDial = (props: DrawerControlledDialProps) => (
  <CreateEntityControlledDial
    entityType="IngestionRss"
    {...props}
  />
);

interface IngestionRssAddInput {
  name: string;
  description?: string;
  scheduling_period?: string;
  uri: string;
  object_marking_refs?: { label: string; value: string }[];
  report_types?: string[];
  created_by_ref?: FieldOption;
  current_state_date?: Date;
  user_id: string | FieldOption;
  automatic_user?: boolean;
  confidence_level?: string;
  ssl_verify?: boolean;
}

const IngestionRssCreationMutation = graphql`
  mutation IngestionRssCreationMutation($input: IngestionRssAddInput!) {
    ingestionRssAdd(input: $input) {
      id
      ...IngestionRssLine_ingestionRss
    }
  }
`;

interface IngestionRssCreationProps {
  paginationOptions: IngestionRssLinesDataTableQuery$variables;
  handleClose?: () => void;
  // Called with the id of the created feed, once the creation drawer has closed.
  onCreated?: (id: string) => void;
  ingestionRssData?: IngestionRssImportQuery$data['ingestionRssAddInputFromImport'];
  triggerButton?: boolean;
  open?: boolean;
  drawerSettings?: {
    title: string;
    button: string;
  };
}

const IngestionRssCreation: FunctionComponent<IngestionRssCreationProps> = ({ paginationOptions,
  handleClose,
  onCreated,
  ingestionRssData,
  triggerButton = true,
  open = false,
  drawerSettings,
}) => {
  const { t_i18n } = useFormatter();
  const [commit] = useApiMutation(IngestionRssCreationMutation);
  const handleSubmit = (values: IngestionRssAddInput, { setSubmitting, resetForm }: FormikHelpers<IngestionRssAddInput>) => {
    const userId
      = typeof values.user_id === 'object'
        ? values.user_id?.value
        : values.user_id;
    const input = {
      name: values.name,
      description: values.description,
      scheduling_period: values.scheduling_period,
      uri: values.uri,
      report_types: values.report_types,
      user_id: userId,
      automatic_user: values.automatic_user ?? true,
      current_state_date: values.current_state_date,
      created_by_ref: values.created_by_ref?.value,
      object_marking_refs: values.object_marking_refs?.map((v) => v.value),
      ...((values.automatic_user !== false) && { confidence_level: Number(values.confidence_level) }),
      ssl_verify: values.ssl_verify,
    };
    commit({
      variables: {
        input,
      },
      updater: (store) => {
        insertNode(store, 'Pagination_ingestionRsss', paginationOptions, 'ingestionRssAdd');
      },
      onCompleted: (response) => {
        setSubmitting(false);
        resetForm();
        const createdId = (response as IngestionRssCreationMutation$data).ingestionRssAdd?.id;
        if (createdId) onCreated?.(createdId);
      },
      onError: () => {
        setSubmitting(false);
      },
    });
  };

  const initialValues: IngestionRssAddInput = {
    name: ingestionRssData?.name || '',
    description: ingestionRssData?.description || '',
    scheduling_period: ingestionRssData?.scheduling_period || '',
    uri: ingestionRssData?.uri || '',
    report_types: ingestionRssData?.report_types
      ? [...ingestionRssData.report_types]
      : [],
    user_id: '',
    automatic_user: true,
    ssl_verify: ingestionRssData?.ssl_verify ?? true,
    current_state_date: ingestionRssData?.current_state_date ? new Date(ingestionRssData.current_state_date) : undefined,
    created_by_ref: ingestionRssData?.created_by_ref ? { ...ingestionRssData.created_by_ref } : undefined,
    object_marking_refs: ingestionRssData?.object_marking_refs
      ? ingestionRssData.object_marking_refs
          .filter((v): v is { label: string; value: string } => Boolean(v))
      : [],
  };

  return (
    <Drawer
      title={drawerSettings?.title ?? t_i18n('Create a RSS ingester')}
      open={open}
      onClose={handleClose}
      controlledDial={triggerButton ? CreateIngestionRssControlledDial : undefined}
    >
      {({ onClose }) => (
        <Formik
          initialValues={initialValues}
          validationSchema={ingestionRssCreationValidation()}
          onSubmit={handleSubmit}
          onReset={onClose}
        >
          {({ submitForm, handleReset, isSubmitting, setFieldValue }) => (
            <Form>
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
                label={t_i18n('RSS Feed URL')}
                fullWidth={true}
                className="mt-5"
              />
              <IngestionCreationUserHandling
                default_confidence_level={50}
                labelTag="F"
              />
              <Field
                component={DateTimePickerField}
                name="current_state_date"
                textFieldProps={{
                  label: t_i18n(
                    'Import from date (empty = all RSS feed possible items)',
                  ),
                  variant: 'outlined',
                  fullWidth: true,
                  style: { marginTop: 20 },
                }}
              />
              <OpenVocabField
                label={t_i18n('Default report types')}
                type="report_types_ov"
                name="report_types"
                onChange={(name, value) => setFieldValue(name, value)}
                containerStyle={fieldSpacingContainerStyle}
                multiple={true}
              />
              <CreatedByField
                name="created_by_ref"
                label={t_i18n('Default author')}
                style={fieldSpacingContainerStyle}
                setFieldValue={setFieldValue}
              />
              <ObjectMarkingField
                label={t_i18n('Default marking definitions')}
                name="object_marking_refs"
                style={fieldSpacingContainerStyle}
                setFieldValue={setFieldValue}
              />
              <Field
                component={SwitchField}
                type="checkbox"
                name="ssl_verify"
                label={t_i18n('Verify SSL certificate')}
                containerstyle={fieldSpacingContainerStyle}
              />
              <FormButtonContainer>
                <Button
                  variant="secondary"
                  onClick={handleReset}
                  disabled={isSubmitting}
                >
                  {t_i18n('Cancel')}
                </Button>
                <Button
                  onClick={submitForm}
                  disabled={isSubmitting}
                >
                  {drawerSettings?.button ?? t_i18n('Create')}
                </Button>
              </FormButtonContainer>
            </Form>
          )}
        </Formik>
      )}
    </Drawer>
  );
};

export default IngestionRssCreation;
