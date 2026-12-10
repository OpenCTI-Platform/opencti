import React, { FunctionComponent, useEffect, useState } from 'react';
import { Field, Form } from 'formik';
import Formik from '@components/common/custom_fields/CustomFieldsFormik';
import CustomFieldValuesCreation from '@components/common/custom_fields/CustomFieldValuesCreation';
import { getCustomFieldValues } from '../../../../utils/customFields';
import Button from '@common/button/Button';
import * as Yup from 'yup';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import { FormikConfig } from 'formik/dist/types';
import Drawer, { DrawerControlledDialProps } from '@components/common/drawer/Drawer';
import ConfidenceField from '@components/common/form/ConfidenceField';
import { useFormatter } from '../../../../components/i18n';
import { handleErrorInForm } from '../../../../relay/environment';
import CreatedByField from '../../common/form/CreatedByField';
import ObjectLabelField from '../../common/form/ObjectLabelField';
import ObjectMarkingField from '../../common/form/ObjectMarkingField';
import MarkdownField from '../../../../components/fields/markdownField/MarkdownField';
import { ExternalReferencesField } from '../../common/form/ExternalReferencesField';
import { useDynamicSchemaCreationValidation, useIsMandatoryAttribute, yupShapeConditionalRequired } from '../../../../utils/hooks/useEntitySettings';
import { insertNode } from '../../../../utils/store';
import OpenVocabField from '../../common/form/OpenVocabField';
import { SystemCreationMutation, SystemCreationMutation$variables } from './__generated__/SystemCreationMutation.graphql';
import { SystemsLinesPaginationQuery$variables } from './__generated__/SystemsLinesPaginationQuery.graphql';
import { FieldOption, fieldSpacingContainerStyle } from '../../../../utils/field';
import useDefaultValues from '../../../../utils/hooks/useDefaultValues';
import CustomFileUploader from '../../common/files/CustomFileUploader';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import useBulkCommit from '../../../../utils/hooks/useBulkCommit';
import BulkResult from '../../../../components/BulkResult';
import { splitMultilines } from '../../../../utils/String';
import BulkTextModal from '../../../../components/fields/BulkTextField/BulkTextModal';
import ProgressBar from '../../../../components/ProgressBar';
import BulkTextField from '../../../../components/fields/BulkTextField/BulkTextField';
import BulkTextModalButton from '../../../../components/fields/BulkTextField/BulkTextModalButton';
import FormButtonContainer from '@common/form/FormButtonContainer';
import useMarkdownCreationFilesInput from '../../../../utils/markdown/useMarkdownCreationFilesInput';
import SystemFields from './SystemFields';

const systemMutation = graphql`
  mutation SystemCreationMutation($input: SystemAddInput!) {
    systemAdd(input: $input) {
      id
      standard_id
      name
      representative {
        main
      }
      description
      confidence
      entity_type
      parent_types
      ...SystemLine_node
    }
  }
`;

const SYSTEM_TYPE = 'System';

interface SystemAddInput {
  name: string;
  description: string;
  confidence: number | null;
  x_opencti_reliability: string | undefined;
  x_opencti_system_category: string | undefined;
  x_opencti_system_subcategory: string | undefined;
  x_opencti_internet_facing: string | undefined;
  x_opencti_criticality: string | undefined;
  x_opencti_environment: string | undefined;
  x_opencti_owner: string | undefined;
  x_opencti_platform: string | undefined;
  createdBy: FieldOption | undefined;
  objectMarking: FieldOption[];
  objectLabel: FieldOption[];
  externalReferences: { value: string }[];
  file: File | null;
}

interface SystemFormProps {
  updater: (store: RecordSourceSelectorProxy, key: string, response: SystemCreationMutation['response']['systemAdd']) => void;
  onReset?: () => void;
  onCompleted?: () => void;
  defaultCreatedBy?: { value: string; label: string };
  defaultMarkingDefinitions?: { value: string; label: string }[];
  inputValue?: string;
  bulkModalOpen?: boolean;
  onBulkModalClose: () => void;
}

export const SystemCreationForm: FunctionComponent<SystemFormProps> = ({
  updater,
  onReset,
  onCompleted,
  defaultCreatedBy,
  defaultMarkingDefinitions,
  inputValue,
  bulkModalOpen = false,
  onBulkModalClose,
}) => {
  const { t_i18n } = useFormatter();
  const [progressBarOpen, setProgressBarOpen] = useState(false);

  const { mandatoryAttributes } = useIsMandatoryAttribute(SYSTEM_TYPE);
  const basicShape = yupShapeConditionalRequired({
    name: Yup.string().min(2),
    description: Yup.string().nullable(),
    confidence: Yup.number().nullable(),
    x_opencti_reliability: Yup.string()
      .nullable(),
    x_opencti_system_category: Yup.string().nullable(),
    x_opencti_system_subcategory: Yup.string().nullable(),
    x_opencti_internet_facing: Yup.string().nullable(),
    x_opencti_criticality: Yup.string().nullable(),
    x_opencti_environment: Yup.string().nullable(),
    x_opencti_owner: Yup.string().nullable(),
    x_opencti_platform: Yup.string().nullable(),
    createdBy: Yup.object().nullable(),
    objectMarking: Yup.array().nullable(),
  }, mandatoryAttributes);
  const systemValidator = useDynamicSchemaCreationValidation(mandatoryAttributes, basicShape);

  const [commit] = useApiMutation<SystemCreationMutation>(
    systemMutation,
    undefined,
    { successMessage: `${t_i18n('entity_System')} ${t_i18n('successfully created')}` },
  );
  const { buildCreationFilesInput, registerMarkdownImagesController } = useMarkdownCreationFilesInput();
  const {
    bulkCommit,
    bulkCount,
    bulkCurrentCount,
    bulkResultProps,
    resetBulk,
  } = useBulkCommit<SystemCreationMutation>({
    commit,
    relayUpdater: (store, response) => {
      if (updater) {
        updater(store, 'systemAdd', response?.systemAdd);
      }
    },
  });

  useEffect(() => {
    if (bulkCount > 1) {
      setProgressBarOpen(true);
    }
  }, [bulkCount]);

  const onSubmit: FormikConfig<SystemAddInput>['onSubmit'] = (
    values,
    {
      setSubmitting,
      setErrors,
      resetForm,
    },
  ) => {
    const allNames = splitMultilines(values.name);
    const variables: SystemCreationMutation$variables[] = allNames.map((name) => ({
      input: {
        ...getCustomFieldValues(values),
        ...buildCreationFilesInput(values.file ? [values.file] : []),
        name,
        description: values.description,
        x_opencti_reliability: values.x_opencti_reliability,
        x_opencti_system_category: values.x_opencti_system_category,
        x_opencti_system_subcategory: values.x_opencti_system_subcategory,
        x_opencti_internet_facing: values.x_opencti_internet_facing,
        x_opencti_criticality: values.x_opencti_criticality,
        x_opencti_environment: values.x_opencti_environment,
        x_opencti_owner: values.x_opencti_owner,
        x_opencti_platform: values.x_opencti_platform,
        createdBy: values.createdBy?.value,
        confidence: parseInt(String(values.confidence), 10),
        objectMarking: values.objectMarking.map((v) => v.value),
        objectLabel: values.objectLabel.map((v) => v.value),
        externalReferences: values.externalReferences.map(({ value }) => value),
      },
    }));

    bulkCommit({
      variables,
      onStepError: (error) => {
        handleErrorInForm(error, setErrors);
      },
      onCompleted: (total: number) => {
        setSubmitting(false);
        if (total < 2) {
          resetForm();
          onCompleted?.();
        }
      },
    });
  };

  const initialValues = useDefaultValues(
    SYSTEM_TYPE,
    {
      name: inputValue ?? '',
      description: '',
      confidence: null,
      x_opencti_reliability: undefined,
      x_opencti_system_category: undefined,
      x_opencti_system_subcategory: undefined,
      x_opencti_internet_facing: undefined,
      x_opencti_criticality: undefined,
      x_opencti_environment: undefined,
      x_opencti_owner: undefined,
      x_opencti_platform: undefined,
      createdBy: defaultCreatedBy ?? undefined, // undefined for Require Fields Flagging, if Configured Mandatory Field
      objectMarking: defaultMarkingDefinitions ?? [],
      objectLabel: [],
      externalReferences: [],
      file: null,
    },
  );

  return (
    <Formik<SystemAddInput>
      entityType={SYSTEM_TYPE}
      initialValues={initialValues}
      validationSchema={systemValidator}
      validateOnChange={false}
      validateOnBlur={false}
      onSubmit={onSubmit}
      onReset={onReset}
    >
      {({
        submitForm,
        handleReset,
        isSubmitting,
        setFieldValue,
        values,
        resetForm,
      }) => (
        <>
          <BulkTextModal
            open={bulkModalOpen}
            onClose={onBulkModalClose}
            onValidate={async (val) => {
              await setFieldValue('name', val);
              if (splitMultilines(val).length > 1) {
                await setFieldValue('file', null);
              }
            }}
            formValue={values.name}
          />
          <ProgressBar
            open={progressBarOpen}
            value={(bulkCurrentCount / bulkCount) * 100}
            label={`${bulkCurrentCount}/${bulkCount}`}
            title={t_i18n('Create multiple entities')}
            onClose={() => {
              setProgressBarOpen(false);
              resetForm();
              resetBulk();
              onCompleted?.();
            }}
          >
            <BulkResult {...bulkResultProps} variablesToString={(v) => v.input.name} />
          </ProgressBar>
          <Form>
            <Field
              component={BulkTextField}
              variant="outlined"
              name="name"
              label={t_i18n('Name')}
              required={(mandatoryAttributes.includes('name'))}
              fullWidth={true}
              detectDuplicate={['User']}
            />
            <Field
              component={MarkdownField}
              name="description"
              label={t_i18n('Description')}
              required={(mandatoryAttributes.includes('description'))}
              fullWidth={true}
              multiline={true}
              rows="4"
              style={fieldSpacingContainerStyle}
              autoPersistOnBlur={false}
              registerMarkdownImagesController={registerMarkdownImagesController}
              uploadFileMarkings={values.objectMarking.map(({ value }) => value)}
            />
            <ConfidenceField
              entityType="System"
              containerStyle={fieldSpacingContainerStyle}
            />
            <OpenVocabField
              label={t_i18n('Reliability')}
              type="reliability_ov"
              name="x_opencti_reliability"
              required={(mandatoryAttributes.includes('x_opencti_reliability'))}
              containerStyle={fieldSpacingContainerStyle}
              multiple={false}
              onChange={setFieldValue}
            />
            <SystemFields
              mandatoryAttributes={mandatoryAttributes}
              setFieldValue={setFieldValue}
            />
            <CreatedByField
              name="createdBy"
              required={(mandatoryAttributes.includes('createdBy'))}
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
            />
            <ObjectLabelField
              name="objectLabel"
              required={(mandatoryAttributes.includes('objectLabel'))}
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
              values={values.objectLabel}
            />
            <ObjectMarkingField
              name="objectMarking"
              required={(mandatoryAttributes.includes('objectMarking'))}
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
            />
            <ExternalReferencesField
              name="externalReferences"
              required={(mandatoryAttributes.includes('externalReferences'))}
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
              values={values.externalReferences}
            />
            <Field
              component={CustomFileUploader}
              name="file"
              setFieldValue={setFieldValue}
              disabled={splitMultilines(values.name).length > 1}
              noFileSelectedLabel={splitMultilines(values.name).length > 1
                ? t_i18n('File upload not allowed in bulk creation')
                : undefined
              }
            />
            <CustomFieldValuesCreation />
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
                {t_i18n('Create')}
              </Button>
            </FormButtonContainer>
          </Form>
        </>
      )}
    </Formik>
  );
};

const SystemCreation = ({
  paginationOptions,
}: {
  paginationOptions: SystemsLinesPaginationQuery$variables;
}) => {
  const { t_i18n } = useFormatter();
  const [bulkOpen, setBulkOpen] = useState(false);
  const updater = (store: RecordSourceSelectorProxy) => insertNode(store, 'Pagination_systems', paginationOptions, 'systemAdd');
  const CreateSystemControlledDial = (props: DrawerControlledDialProps) => (
    <CreateEntityControlledDial entityType="System" {...props} />
  );

  return (
    <Drawer
      title={t_i18n('Create a system')}
      header={<BulkTextModalButton onClick={() => setBulkOpen(true)} />}
      controlledDial={CreateSystemControlledDial}
    >
      {({ onClose }) => (
        <SystemCreationForm
          updater={updater}
          onCompleted={onClose}
          onReset={onClose}
          bulkModalOpen={bulkOpen}
          onBulkModalClose={() => setBulkOpen(false)}
        />
      )}
    </Drawer>
  );
};

export default SystemCreation;
