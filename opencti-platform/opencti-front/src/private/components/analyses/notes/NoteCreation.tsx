import Button from '@common/button/Button';
import { NotesLinesPaginationQuery$variables } from '@components/analyses/__generated__/NotesLinesPaginationQuery.graphql';
import Drawer, { DrawerControlledDialProps } from '@components/common/drawer/Drawer';
import { Field, Form } from 'formik';
import Formik from '@components/common/custom_fields/CustomFieldsFormik';
import CustomFieldValuesCreation from '@components/common/custom_fields/CustomFieldValuesCreation';
import { getCustomFieldValues } from '../../../../utils/customFields';
import { FormikConfig } from 'formik/dist/types';
import { FunctionComponent } from 'react';
import { graphql } from 'react-relay';
import { RecordSourceSelectorProxy } from 'relay-runtime';
import * as Yup from 'yup';
import FormButtonContainer from '../../../../components/common/form/FormButtonContainer';
import CreateEntityControlledDial from '../../../../components/CreateEntityControlledDial';
import DateTimePickerField from '../../../../components/DateTimePickerField';
import MarkdownField from '../../../../components/fields/markdownField/MarkdownField';
import SliderField from '../../../../components/fields/SliderField';
import { useFormatter } from '../../../../components/i18n';
import TextField from '../../../../components/TextField';
import { FieldOption, fieldSpacingContainerStyle } from '../../../../utils/field';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useDefaultValues from '../../../../utils/hooks/useDefaultValues';
import { useDynamicSchemaCreationValidation, useIsMandatoryAttribute, yupShapeConditionalRequired } from '../../../../utils/hooks/useEntitySettings';
import useMarkdownCreationFilesInput from '../../../../utils/markdown/useMarkdownCreationFilesInput';
import useGranted, { KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';
import { insertNode } from '../../../../utils/store';
import CustomFileUploader from '../../common/files/CustomFileUploader';
import ConfidenceField from '../../common/form/ConfidenceField';
import CreatedByField from '../../common/form/CreatedByField';
import { ExternalReferencesField } from '../../common/form/ExternalReferencesField';
import ObjectLabelField from '../../common/form/ObjectLabelField';
import ObjectMarkingField from '../../common/form/ObjectMarkingField';
import OpenVocabField from '../../common/form/OpenVocabField';
import { NoteCreationMutation, NoteCreationMutation$variables } from './__generated__/NoteCreationMutation.graphql';
import { NoteCreationUserMutation } from './__generated__/NoteCreationUserMutation.graphql';

export const noteCreationUserMutation = graphql`
  mutation NoteCreationUserMutation($input: NoteUserAddInput!) {
    userNoteAdd(input: $input) {
      id
      representative {
        main
      }
      standard_id
      entity_type
      parent_types
      attribute_abstract
      content
      ...NotesLine_node
    }
  }
`;

export const noteCreationMutation = graphql`
  mutation NoteCreationMutation($input: NoteAddInput!) {
    noteAdd(input: $input) {
      id
      standard_id
      entity_type
      parent_types
      attribute_abstract
      content
      ...NotesLine_node
    }
  }
`;

interface NoteAddInput {
  created: Date | null;
  attribute_abstract: string;
  content: string;
  note_types: string[];
  confidence: number | undefined;
  likelihood?: number;
  createdBy: FieldOption | undefined;
  objectMarking: FieldOption[];
  objectLabel: FieldOption[];
  externalReferences: { value: string }[];
  file: File | undefined;
}

interface NoteCreationProps {
  inputValue?: string;
  display?: boolean;
  contextual?: boolean;
  paginationOptions: NotesLinesPaginationQuery$variables;
}

interface NoteFormProps {
  updater: (
    store: RecordSourceSelectorProxy,
    key: string,
    response: NoteCreationMutation['response']['noteAdd'] | NoteCreationUserMutation['response']['userNoteAdd'],
  ) => void;
  onClose?: () => void;
  inputValue?: string;
  defaultCreatedBy?: FieldOption;
  defaultMarkingDefinitions?: FieldOption[];
  defaultConfidence?: number;
  marginTop?: boolean;
  // Entities or relationships the note is created about: it is attached to them as soon as it is created
  objects?: string[];
}

export const NOTE_TYPE = 'Note';

export const NoteCreationForm: FunctionComponent<NoteFormProps> = ({
  updater,
  onClose,
  inputValue,
  defaultConfidence,
  defaultCreatedBy,
  defaultMarkingDefinitions,
  marginTop,
  objects,
}) => {
  const { t_i18n } = useFormatter();
  const userIsKnowledgeEditor = useGranted([KNOWLEDGE_KNUPDATE]);
  const { mandatoryAttributes } = useIsMandatoryAttribute(NOTE_TYPE);
  const basicShape = yupShapeConditionalRequired({
    created: Yup.date()
      .typeError(t_i18n('The value must be a datetime (yyyy-MM-dd hh:mm (a|p)m)')),
    attribute_abstract: Yup.string().nullable(),
    content: Yup.string().trim().min(2),
    confidence: Yup.number().nullable(),
    note_types: Yup.array().nullable(),
    likelihood: Yup.number().min(0).max(100),
    createdBy: Yup.object().nullable(),
    objectLabel: Yup.array().nullable(),
    objectMarking: Yup.array().nullable(),
    externalReferences: Yup.array().nullable(),
    file: Yup.mixed().nullable(),
  }, mandatoryAttributes);
  // createdBy must be excluded from the validation if user is not an editor, it will be handled directly by the backend
  const noteValidator = useDynamicSchemaCreationValidation(
    mandatoryAttributes,
    basicShape,
    userIsKnowledgeEditor ? [] : ['createdBy'],
  );

  const [commit] = useApiMutation(
    userIsKnowledgeEditor
      ? noteCreationMutation
      : noteCreationUserMutation,
    undefined,
    { successMessage: `${t_i18n('entity_Note')} ${t_i18n('successfully created')}` },
  );

  const { buildCreationFilesInput, registerMarkdownImagesController } = useMarkdownCreationFilesInput();

  const onSubmit: FormikConfig<NoteAddInput>['onSubmit'] = async (
    values,
    { setSubmitting, resetForm },
  ) => {
    const input: NoteCreationMutation$variables['input'] = {
      ...getCustomFieldValues(values),
      ...buildCreationFilesInput(values.file ? [values.file] : []),
      created: values.created,
      attribute_abstract: values.attribute_abstract,
      content: values.content,
      note_types: values.note_types,
      confidence: parseInt(String(values.confidence), 10),
      likelihood: parseInt(String(values.likelihood), 10),
      createdBy: values.createdBy?.value,
      objectMarking: values.objectMarking.map((v) => v.value),
      objectLabel: values.objectLabel.map((v) => v.value),
      externalReferences: values.externalReferences.map(({ value }) => value),
      ...(objects ? { objects } : {}),
    };
    if (!userIsKnowledgeEditor) {
      delete input.createdBy;
    }
    commit({
      variables: {
        input,
      },
      updater: (store, response) => {
        if (!updater) return;
        // The mutation depends on the user's capabilities, and so does its root field
        if (userIsKnowledgeEditor) {
          updater(store, 'noteAdd', (response as NoteCreationMutation['response'] | null)?.noteAdd);
        } else {
          updater(store, 'userNoteAdd', (response as NoteCreationUserMutation['response'] | null)?.userNoteAdd);
        }
      },
      onCompleted: () => {
        setSubmitting(false);
        resetForm();
        if (onClose) {
          onClose();
        }
      },
      onError: () => {
        setSubmitting(false);
      },
    });
  };

  const initialValues = useDefaultValues<NoteAddInput>(NOTE_TYPE, {
    created: null,
    attribute_abstract: '',
    content: inputValue ?? '',
    note_types: [],
    confidence: defaultConfidence,
    likelihood: 50,
    createdBy: defaultCreatedBy,
    objectMarking: defaultMarkingDefinitions ?? [],
    objectLabel: [],
    externalReferences: [],
    file: undefined,
  });

  return (
    <Formik<NoteAddInput>
      entityType={NOTE_TYPE}
      initialValues={initialValues}
      validationSchema={noteValidator}
      validateOnChange={true}
      validateOnBlur={true}
      onSubmit={onSubmit}
      onReset={onClose}
    >
      {({ submitForm, handleReset, isSubmitting, setFieldValue, values }) => (
        <Form>
          <Field
            component={DateTimePickerField}
            name="created"
            textFieldProps={{
              label: t_i18n('Publication date'),
              variant: 'outlined',
              fullWidth: true,
              required: mandatoryAttributes.includes('created'),
            }}
            sx={marginTop ? { marginTop: 2 } : undefined}
          />
          <Field
            component={TextField}
            name="attribute_abstract"
            label={t_i18n('Abstract')}
            required={(mandatoryAttributes.includes('attribute_abstract'))}
            fullWidth={true}
            className="mt-5"
            askAi={true}
          />
          <Field
            component={MarkdownField}
            name="content"
            label={t_i18n('Content')}
            required={(mandatoryAttributes.includes('content'))}
            fullWidth={true}
            multiline={true}
            rows="4"
            formikSyncMode="immediate"
            style={{ marginTop: 20 }}
            askAi={true}
            autoPersistOnBlur={false}
            registerMarkdownImagesController={registerMarkdownImagesController}
            uploadFileMarkings={values.objectMarking.map((v) => v.value)}
          />
          <OpenVocabField
            label={t_i18n('Note types')}
            type="note_types_ov"
            name="note_types"
            required={(mandatoryAttributes.includes('note_types'))}
            onChange={(name, value) => setFieldValue(name, value)}
            containerStyle={fieldSpacingContainerStyle}
            multiple={true}
          />
          <ConfidenceField
            entityType="Note"
            containerStyle={fieldSpacingContainerStyle}
          />
          <div style={fieldSpacingContainerStyle}>
            <Field
              component={SliderField}
              name="likelihood"
              required={(mandatoryAttributes.includes('likelihood'))}
              label={t_i18n('Likelihood')}
            />
          </div>
          {userIsKnowledgeEditor && (
            <CreatedByField
              name="createdBy"
              required={(mandatoryAttributes.includes('createdBy'))}
              style={fieldSpacingContainerStyle}
              setFieldValue={setFieldValue}
            />
          )}
          <ObjectLabelField
            name="objectLabel"
            required={(mandatoryAttributes.includes('objectLabel'))}
            style={{ marginTop: userIsKnowledgeEditor ? 20 : 10 }}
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
          <CustomFileUploader setFieldValue={setFieldValue} />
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
      )}
    </Formik>
  );
};

const NoteCreation: FunctionComponent<NoteCreationProps> = ({
  inputValue,
  paginationOptions,
}) => {
  const { t_i18n } = useFormatter();
  const updater = (store: RecordSourceSelectorProxy, key: string) => {
    return insertNode(store, 'Pagination_notes', paginationOptions, key);
  };
  const CreateNoteControlledDial = (props: DrawerControlledDialProps) => (
    <CreateEntityControlledDial entityType="Note" {...props} />
  );
  return (
    <Drawer
      title={t_i18n('Create a note')}
      controlledDial={CreateNoteControlledDial}
    >
      <NoteCreationForm
        inputValue={inputValue}
        updater={updater}
      />
    </Drawer>
  );
};

export default NoteCreation;
